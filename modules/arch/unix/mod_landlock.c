/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * mod_landlock: confine the filesystem access of httpd's unprivileged
 * processes with the Linux Landlock LSM.
 *
 * The parent process is left alone: it still reads the configuration,
 * opens the logs and listeners, and handles graceful restarts.  Every
 * process that goes through the drop_privileges hook (MPM children, the
 * mod_cgid daemon and therefore the CGI scripts it starts) restricts
 * itself after mod_unixd has switched to the unprivileged user and
 * before any thread is created, so that all later threads inherit the
 * restriction.  From then on only the paths in the allow-list can be
 * opened; file descriptors opened earlier (logs, listeners, the
 * scoreboard, TLS keys already loaded) keep working.
 *
 * Landlock needs no privileges, but requires no_new_privs, which means a
 * setuid helper such as suexec can no longer raise its privileges.  With
 * "LandlockSuexec On" the ruleset is applied instead just before
 * mod_unixd switches user, while the process still has CAP_SYS_ADMIN, so
 * no_new_privs is not needed and suexec keeps working (inside the same
 * sandbox).
 */

#include "apr_strings.h"
#include "apr_tables.h"

#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_main.h"
#include "ap_mpm.h"
#include "mpm_common.h"
#include "unixd.h"

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/landlock.h>

module AP_MODULE_DECLARE_DATA landlock_module;

#define LL_READ  0
#define LL_WRITE 1
#define LL_EXEC  2

typedef struct {
    const char *path;
    int mode;               /* LL_READ, LL_WRITE or LL_EXEC */
    int automatic;          /* added by the module, not by a directive */
} ll_path;

typedef struct {
    int enabled;            /* -1 unset, 0 off, 1 on */
    int suexec;             /* -1 unset, 0 off, 1 on */
    apr_array_header_t *paths;
} ll_config;

/* Files and directories every process needs: shared libraries loaded
 * lazily (NSS, iconv, libgcc_s), resolver and time zone data.  They are
 * read-only and hold no secrets.
 */
static const char *const ll_base_read[] = {
    "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/libexec",
    "/etc/ld.so.cache", "/etc/localtime", "/usr/share/zoneinfo",
    "/etc/hosts", "/etc/host.conf", "/etc/resolv.conf", "/etc/gai.conf",
    "/etc/nsswitch.conf", "/etc/services", "/etc/protocols",
    "/etc/passwd", "/etc/group",
    "/dev/urandom", "/dev/random",
    NULL
};

static const char *const ll_base_write[] = {
    "/dev/null",
    NULL
};

/* The C library has no wrappers for the Landlock system calls. */
static int ll_create_ruleset(const struct landlock_ruleset_attr *attr,
                             size_t size, __u32 flags)
{
    return (int)syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int ll_add_rule(int ruleset_fd, enum landlock_rule_type type,
                       const void *attr, __u32 flags)
{
    return (int)syscall(__NR_landlock_add_rule, ruleset_fd, type, attr, flags);
}

static int ll_restrict_self(int ruleset_fd, __u32 flags)
{
    return (int)syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int ll_abi(void)
{
    return ll_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
}

/* All filesystem rights the running kernel knows: whatever is handled
 * and not granted by a rule is denied.
 */
static __u64 ll_handled(int abi)
{
    __u64 access = LANDLOCK_ACCESS_FS_EXECUTE
                 | LANDLOCK_ACCESS_FS_WRITE_FILE
                 | LANDLOCK_ACCESS_FS_READ_FILE
                 | LANDLOCK_ACCESS_FS_READ_DIR
                 | LANDLOCK_ACCESS_FS_REMOVE_DIR
                 | LANDLOCK_ACCESS_FS_REMOVE_FILE
                 | LANDLOCK_ACCESS_FS_MAKE_CHAR
                 | LANDLOCK_ACCESS_FS_MAKE_DIR
                 | LANDLOCK_ACCESS_FS_MAKE_REG
                 | LANDLOCK_ACCESS_FS_MAKE_SOCK
                 | LANDLOCK_ACCESS_FS_MAKE_FIFO
                 | LANDLOCK_ACCESS_FS_MAKE_BLOCK
                 | LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        access |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5) {
        access |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
#endif
    return access;
}

/* Rights to grant for one allow-list entry.  Directory-only rights must
 * not be passed for a non-directory, or landlock_add_rule(2) fails.
 */
static __u64 ll_rights(int mode, int is_dir)
{
    __u64 file = LANDLOCK_ACCESS_FS_READ_FILE;
    __u64 dir = LANDLOCK_ACCESS_FS_READ_DIR;

    switch (mode) {
    case LL_WRITE:
        file |= LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
        file |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
        dir |= LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR
             | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR;
#ifdef LANDLOCK_ACCESS_FS_REFER
        dir |= LANDLOCK_ACCESS_FS_REFER;
#endif
        break;
    case LL_EXEC:
        file |= LANDLOCK_ACCESS_FS_EXECUTE;
        break;
    default:
        break;
    }
    return is_dir ? (file | dir) : file;
}

static void *create_server_config(apr_pool_t *p, server_rec *s)
{
    ll_config *conf = apr_pcalloc(p, sizeof(*conf));

    conf->enabled = -1;
    conf->suexec = -1;
    conf->paths = apr_array_make(p, 8, sizeof(ll_path));
    return conf;
}

static ll_config *ll_main_config(void)
{
    return ap_get_module_config(ap_server_conf->module_config,
                                &landlock_module);
}

static void ll_add(apr_array_header_t *paths, const char *path, int mode,
                   int automatic)
{
    ll_path *e = apr_array_push(paths);

    e->path = path;
    e->mode = mode;
    e->automatic = automatic;
}

static const char *set_sandbox(cmd_parms *cmd, void *dummy, int flag)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    ll_config *conf;

    if (err) {
        return err;
    }
    conf = ap_get_module_config(cmd->server->module_config, &landlock_module);
    conf->enabled = flag;
    return NULL;
}

static const char *set_suexec(cmd_parms *cmd, void *dummy, int flag)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    ll_config *conf;

    if (err) {
        return err;
    }
    conf = ap_get_module_config(cmd->server->module_config, &landlock_module);
    conf->suexec = flag;
    return NULL;
}

static const char *add_path(cmd_parms *cmd, void *dummy, const char *arg)
{
    const char *err = ap_check_cmd_context(cmd, GLOBAL_ONLY);
    ll_config *conf;
    const char *path;

    if (err) {
        return err;
    }
    path = ap_server_root_relative(cmd->pool, arg);
    if (!path) {
        return apr_pstrcat(cmd->pool, cmd->cmd->name, ": invalid path ",
                           arg, NULL);
    }
    conf = ap_get_module_config(cmd->server->module_config, &landlock_module);
    ll_add(conf->paths, path, (int)(apr_uintptr_t)cmd->info, 0);
    return NULL;
}

static void ll_add_loaders(apr_pool_t *p, apr_array_header_t *paths)
{
    static const char *const patterns[] = {
        "/lib/ld-*", "/lib64/ld-*", "/lib/*/ld-*",
        "/usr/lib/ld-*", "/usr/lib64/ld-*", "/usr/lib/*/ld-*",
        NULL
    };
    int i;

    for (i = 0; patterns[i]; i++) {
        glob_t g;
        size_t j;

        if (glob(patterns[i], 0, NULL, &g) != 0) {
            continue;
        }
        for (j = 0; j < g.gl_pathc; j++) {
            ll_add(paths, apr_pstrdup(p, g.gl_pathv[j]), LL_EXEC, 1);
        }
        globfree(&g);
    }
}

/* In the parent: check that Landlock is usable when the sandbox is on,
 * add the automatic entries and report allow-list problems once instead
 * of in every child.
 */
static int ll_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                          apr_pool_t *ptemp, server_rec *s)
{
    ll_config *conf = ll_main_config();
    server_rec *vs;
    int abi, i;

    if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_CREATE_PRE_CONFIG
        || conf->enabled != 1) {
        return OK;
    }

    abi = ll_abi();
    if (abi < 1) {
        ap_log_error(APLOG_MARK, APLOG_EMERG, errno, s, APLOGNO(10715)
                     "LandlockSandbox is on, but the kernel does not "
                     "support Landlock (disabled or older than Linux 5.13)");
        return !OK;
    }

    for (i = 0; ll_base_read[i]; i++) {
        ll_add(conf->paths, ll_base_read[i], LL_READ, 1);
    }
    for (i = 0; ll_base_write[i]; i++) {
        ll_add(conf->paths, ll_base_write[i], LL_WRITE, 1);
    }
    for (vs = s; vs; vs = vs->next) {
        core_server_config *core = ap_get_core_module_config(vs->module_config);

        if (core->ap_document_root) {
            ll_add(conf->paths, core->ap_document_root, LL_READ, 1);
        }
    }

#ifdef SUEXEC_BIN
    if (conf->suexec == 1) {
        ll_add(conf->paths, SUEXEC_BIN, LL_EXEC, 1);
    }
#endif

    /* execve() of a dynamically linked program also opens its ELF
     * interpreter for execution, so allowing any program to run means
     * allowing the dynamic loader (only the loader, not all libraries).
     */
    for (i = 0; i < conf->paths->nelts; i++) {
        if (APR_ARRAY_IDX(conf->paths, i, ll_path).mode == LL_EXEC) {
            ll_add_loaders(pconf, conf->paths);
            break;
        }
    }

    for (i = 0; i < conf->paths->nelts; i++) {
        ll_path *e = &APR_ARRAY_IDX(conf->paths, i, ll_path);
        struct stat st;

        if (!e->automatic && stat(e->path, &st) != 0) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, errno, s, APLOGNO(10716)
                         "Landlock: cannot access %s, it will stay "
                         "unreachable for the sandboxed processes", e->path);
        }
    }

    if (conf->suexec == 1) {
        if (ap_unixd_config.chroot_dir) {
            ap_log_error(APLOG_MARK, APLOG_EMERG, 0, s, APLOGNO(10717)
                         "LandlockSuexec cannot be combined with ChrootDir");
            return !OK;
        }
        if (!ap_unixd_config.suexec_enabled) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, APLOGNO(10718)
                         "LandlockSuexec is on, but suEXEC is not available");
        }
    }
    else if (ap_unixd_config.suexec_enabled) {
        ap_log_error(APLOG_MARK, APLOG_NOTICE, 0, s, APLOGNO(10719)
                     "Landlock: suEXEC is available but cannot change "
                     "user in sandboxed processes (no_new_privs is set); "
                     "see LandlockSuexec");
    }

    ap_log_error(APLOG_MARK, APLOG_INFO, 0, s, APLOGNO(10720)
                 "Landlock: ABI version %d, %d allow-list entries",
                 abi, conf->paths->nelts);
    return OK;
}

/* Build the ruleset and restrict this process and its future threads and
 * children.  Any failure is fatal: a process that was asked to be
 * sandboxed must not serve requests without it.  |nnp| is 0 only when
 * called before mod_unixd, while the process still runs as root.
 */
static int ll_apply(server_rec *s, int nnp)
{
    ll_config *conf = ll_main_config();
    struct landlock_ruleset_attr attr;
    int abi, ruleset_fd, i;

    abi = ll_abi();
    if (abi < 1) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, errno, s, APLOGNO(10721)
                     "Landlock: not supported by the kernel");
        return !OK;
    }

    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = ll_handled(abi);
    ruleset_fd = ll_create_ruleset(&attr, sizeof(attr), 0);
    if (ruleset_fd < 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, errno, s, APLOGNO(10722)
                     "Landlock: cannot create the ruleset");
        return !OK;
    }

    for (i = 0; i < conf->paths->nelts; i++) {
        ll_path *e = &APR_ARRAY_IDX(conf->paths, i, ll_path);
        struct landlock_path_beneath_attr pb;
        struct stat st;
        int fd;

        fd = open(e->path, O_PATH | O_CLOEXEC);
        if (fd < 0) {
            /* Already reported by the parent, or an optional base path. */
            continue;
        }
        if (fstat(fd, &st) != 0) {
            close(fd);
            continue;
        }
        pb.allowed_access = ll_rights(e->mode, S_ISDIR(st.st_mode))
                            & attr.handled_access_fs;
        pb.parent_fd = fd;
        if (ll_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                              &pb, 0) != 0) {
            ap_log_error(APLOG_MARK, APLOG_CRIT, errno, s, APLOGNO(10723)
                         "Landlock: cannot add a rule for %s", e->path);
            close(fd);
            close(ruleset_fd);
            return !OK;
        }
        close(fd);
    }

    if (nnp && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, errno, s, APLOGNO(10724)
                     "Landlock: cannot set no_new_privs");
        close(ruleset_fd);
        return !OK;
    }
    if (ll_restrict_self(ruleset_fd, 0) != 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, errno, s, APLOGNO(10725)
                     "Landlock: cannot enforce the ruleset");
        close(ruleset_fd);
        return !OK;
    }
    close(ruleset_fd);

    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, s, APLOGNO(10726)
                 "Landlock: process %" APR_PID_T_FMT " sandboxed",
                 getpid());
    return OK;
}

/* Default: after mod_unixd has switched to the unprivileged user. */
static int ll_drop_privileges(apr_pool_t *pool, server_rec *s)
{
    ll_config *conf = ll_main_config();

    if (conf->enabled != 1 || conf->suexec == 1) {
        return OK;
    }
    return ll_apply(s, 1);
}

/* LandlockSuexec On: before mod_unixd, while still root.  Landlock accepts
 * CAP_SYS_ADMIN instead of no_new_privs, so setuid programs such as suexec
 * can still change user later; they run inside the same sandbox.
 */
static int ll_drop_privileges_early(apr_pool_t *pool, server_rec *s)
{
    ll_config *conf = ll_main_config();

    if (conf->enabled != 1 || conf->suexec != 1) {
        return OK;
    }
    if (geteuid() != 0) {
        ap_log_error(APLOG_MARK, APLOG_CRIT, 0, s, APLOGNO(10727)
                     "LandlockSuexec needs httpd to be started as root");
        return !OK;
    }
    return ll_apply(s, 0);
}

static void register_hooks(apr_pool_t *p)
{
    static const char *const pre[] = { "mod_unixd.c", NULL };

    ap_hook_post_config(ll_post_config, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_drop_privileges(ll_drop_privileges_early, NULL, pre,
                            APR_HOOK_REALLY_FIRST);
    ap_hook_drop_privileges(ll_drop_privileges, pre, NULL,
                            APR_HOOK_REALLY_LAST);
}

static const command_rec landlock_cmds[] = {
    AP_INIT_FLAG("LandlockSandbox", set_sandbox, NULL, RSRC_CONF,
                 "Confine the unprivileged processes with Landlock "
                 "(On or Off)"),
    AP_INIT_FLAG("LandlockSuexec", set_suexec, NULL, RSRC_CONF,
                 "Apply the sandbox before the switch to User, so that "
                 "suEXEC can still change user (On or Off)"),
    AP_INIT_ITERATE("LandlockReadPath", add_path, (void *)LL_READ, RSRC_CONF,
                    "Files or directories the sandboxed processes may read"),
    AP_INIT_ITERATE("LandlockWritePath", add_path, (void *)LL_WRITE, RSRC_CONF,
                    "Files or directories the sandboxed processes may read, "
                    "write, create and remove"),
    AP_INIT_ITERATE("LandlockExecPath", add_path, (void *)LL_EXEC, RSRC_CONF,
                    "Files or directories the sandboxed processes may read "
                    "and execute"),
    { NULL }
};

AP_DECLARE_MODULE(landlock) = {
    STANDARD20_MODULE_STUFF,
    NULL,                       /* dir config creator */
    NULL,                       /* dir merger */
    create_server_config,       /* server config */
    NULL,                       /* merge server config */
    landlock_cmds,              /* command apr_table_t */
    register_hooks              /* register hooks */
};
