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

#include "mod_proxy.h"
#include "apr_dbm.h"
#include "apr_hash.h"

module AP_MODULE_DECLARE_DATA proxy_express_module;

#include "apu_version.h"

static ap_filter_rec_t *reverse_map_filter_handle;

typedef struct {
    const char *dbmfile;
    const char *dbmtype;
    int enabled;
} express_server_conf;

static const char *set_dbmfile(cmd_parms *cmd,
                               void *dconf,
                               const char *arg)
{
    express_server_conf *sconf;
    sconf = ap_get_module_config(cmd->server->module_config, &proxy_express_module);

    if ((sconf->dbmfile = ap_server_root_relative(cmd->pool, arg)) == NULL) {
        return apr_pstrcat(cmd->pool, "ProxyExpressDBMFile: bad path to file: ",
                           arg, NULL);
    }
    return NULL;
}

static const char *set_dbmtype(cmd_parms *cmd,
                               void *dconf,
                               const char *arg)
{
    express_server_conf *sconf;
    sconf = ap_get_module_config(cmd->server->module_config, &proxy_express_module);

    sconf->dbmtype = arg;

    return NULL;
}

static const char *set_enabled(cmd_parms *cmd,
                               void *dconf,
                               int flag)
{
    express_server_conf *sconf;
    sconf = ap_get_module_config(cmd->server->module_config, &proxy_express_module);

    sconf->enabled = flag;

    return NULL;
}

static void *server_create(apr_pool_t *p, server_rec *s)
{
    express_server_conf *a;

    a = (express_server_conf *)apr_pcalloc(p, sizeof(express_server_conf));

    a->dbmfile = NULL;
    a->dbmtype = NULL;
    a->enabled = -1;   /* unset */

    return (void *)a;
}

static void *server_merge(apr_pool_t *p, void *basev, void *overridesv)
{
    express_server_conf *a, *base, *overrides;

    a         = (express_server_conf *)apr_pcalloc(p,
                                                   sizeof(express_server_conf));
    base      = (express_server_conf *)basev;
    overrides = (express_server_conf *)overridesv;

    a->dbmfile = (overrides->dbmfile) ? overrides->dbmfile : base->dbmfile;
    a->dbmtype = (overrides->dbmtype) ? overrides->dbmtype : base->dbmtype;
    a->enabled = (overrides->enabled != -1) ? overrides->enabled : base->enabled;

    return (void *)a;
}

/* On failure to load the DBM library, *why says why. */
static apr_status_t open_map(apr_dbm_t **db, const char *dbmtype,
                             const char *dbmfile, const char **why,
                             apr_pool_t *p)
{
#if APU_MAJOR_VERSION > 1 || (APU_MAJOR_VERSION == 1 && APU_MINOR_VERSION >= 7)
    const apr_dbm_driver_t *driver;
    const apu_err_t *err = NULL;
    apr_status_t rv;

    *why = NULL;
    rv = apr_dbm_get_driver(&driver, dbmtype, &err, p);
    if (rv != APR_SUCCESS) {
        *why = err ? apr_psprintf(p, "%s (%s: %d)", err->msg, err->reason,
                                  err->rc)
                   : apr_psprintf(p, "%pm", &rv);
        return rv;
    }
    return apr_dbm_open2(db, driver, dbmfile, APR_DBM_READONLY,
                         APR_OS_DEFAULT, p);
#else
    *why = NULL;
    return apr_dbm_open_ex(db, dbmtype, dbmfile, APR_DBM_READONLY,
                           APR_OS_DEFAULT, p);
#endif
}

static int check_config(apr_pool_t *pconf, apr_pool_t *plog,
                        apr_pool_t *ptemp, server_rec *s)
{
    apr_hash_t *checked = apr_hash_make(ptemp);
    int have_proxy = (ap_find_linked_module("mod_proxy.c") != NULL);

    for (; s; s = s->next) {
        express_server_conf *sconf;
        const char *dbmtype, *key;
        const char *why;
        apr_dbm_t *db;
        apr_status_t rv;

        sconf = ap_get_module_config(s->module_config, &proxy_express_module);
        if (sconf->enabled <= 0) {
            continue;
        }
        if (!have_proxy) {
            ap_log_error(APLOG_MARK, APLOG_STARTUP | APLOG_ERR, 0, s, APLOGNO(10731)
                         "ProxyExpressEnable requires mod_proxy, which is "
                         "not loaded");
            return !OK;
        }

        /* mass virtual hosts share one map: check and report it once */
        dbmtype = sconf->dbmtype ? sconf->dbmtype : "default";
        key = sconf->dbmfile ? apr_pstrcat(ptemp, dbmtype, ":",
                                           sconf->dbmfile, NULL) : "";
        if (apr_hash_get(checked, key, APR_HASH_KEY_STRING)) {
            continue;
        }
        apr_hash_set(checked, key, APR_HASH_KEY_STRING, key);

        if (!sconf->dbmfile) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, APLOGNO(10732)
                         "ProxyExpressEnable is on but no ProxyExpressDBMFile "
                         "is set: requests will not be proxied");
            continue;
        }
        rv = open_map(&db, dbmtype, sconf->dbmfile, &why, ptemp);
        if (rv != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_WARNING, rv, s, APLOGNO(10733)
                         "ProxyExpressDBMFile '%s' (type '%s') cannot be "
                         "opened%s%s: requests will not be proxied until "
                         "it can", sconf->dbmfile, dbmtype,
                         why ? ": " : "", why ? why : "");
            continue;
        }
        apr_dbm_close(db);
    }
    return OK;
}

/* Maps Location and similar response headers, as a ProxyPassReverse
 * of "/" to the backend would, without touching mod_proxy's shared
 * configuration.
 */
static apr_status_t reverse_map_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    static const char *const hdrs[] = {
        "Location", "Content-Location", "URI", "Destination", NULL
    };
    request_rec *r = f->r;
    proxy_dir_conf *conf = NULL;
    int i;

    for (i = 0; hdrs[i]; i++) {
        const char *val = apr_table_get(r->headers_out, hdrs[i]);

        if (val) {
            const char *mapped;

            if (!conf) {
                struct proxy_alias *ralias;

                conf = apr_pcalloc(r->pool, sizeof(*conf));
                conf->raliases = apr_array_make(r->pool, 1,
                                                sizeof(struct proxy_alias));
                ralias = apr_array_push(conf->raliases);
                ralias->fake = "/";
                ralias->real = f->ctx;
            }
            mapped = ap_proxy_location_reverse_map(r, conf, val);
            if (mapped != val) {
                apr_table_set(r->headers_out, hdrs[i], mapped);
            }
        }
    }

    ap_remove_output_filter(f);
    return ap_pass_brigade(f->next, bb);
}

static void insert_filter(request_rec *r)
{
    const char *real = ap_get_module_config(r->request_config,
                                            &proxy_express_module);

    if (real) {
        ap_add_output_filter_handle(reverse_map_filter_handle, (void *)real,
                                    r, r->connection);
    }
}

static int xlate_name(request_rec *r)
{
    const char *name;
    char *backend = NULL;
    apr_size_t len;
    apr_dbm_t *db;
    apr_status_t rv;
    apr_datum_t key, val;
    express_server_conf *sconf;
    const char *dbmtype, *why;

    sconf = ap_get_module_config(r->server->module_config, &proxy_express_module);

    if (sconf->enabled <= 0) {
        return DECLINED;
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01001) "proxy_express: Enabled");
    if (!sconf->dbmfile || r->proxyreq
        || (r->filename && strncmp(r->filename, "proxy:", 6) == 0)) {
        /* it should be go on as an internal proxy request */
        return DECLINED;
    }

    /* "OPTIONS *" and the like are for this server; "no-proxy" excludes
     * a request from mapping, as for ProxyPass
     */
    if (r->uri[0] != '/' || apr_table_get(r->subprocess_env, "no-proxy")) {
        return DECLINED;
    }

    dbmtype = sconf->dbmtype ? sconf->dbmtype : "default";

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01002)
                  "proxy_express: Opening DBM file: %s (%s)",
                  sconf->dbmfile, dbmtype);

    rv = open_map(&db, dbmtype, sconf->dbmfile, &why, r->pool);
    if (rv != APR_SUCCESS) {
        if (why) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r,
                         APLOGNO(10275) "The dbm library '%s' could not be loaded: %s",
                         dbmtype, why);
        }
        else {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r,
                         APLOGNO(10276) "The '%s' file '%s' could not be loaded",
                         dbmtype, sconf->dbmfile);
        }
        return DECLINED;
    }

    name = ap_get_server_name(r);
    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01003)
                  "proxy_express: looking for %s", name);
    key.dptr = (char *)name;
    key.dsize = strlen(key.dptr);

    rv = apr_dbm_fetch(db, key, &val);
    if (rv == APR_SUCCESS && val.dptr) {
        backend = apr_pstrmemdup(r->pool, val.dptr, val.dsize);
    }
    apr_dbm_close(db);
    if (rv != APR_SUCCESS) {
        /* gdbm in APR-util before 1.6.2 fails this way for a name not found */
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, rv, r, APLOGNO(10734)
                      "proxy_express: looking up %s in '%s' failed",
                      name, sconf->dbmfile);
        return DECLINED;
    }
    if (!backend) {
        return DECLINED;
    }

    /* the request URI brings its own leading slash */
    len = strlen(backend);
    if (len && backend[len - 1] == '/') {
        backend[len - 1] = '\0';
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01004)
                  "proxy_express: found %s -> %s", name, backend);
    r->filename = apr_pstrcat(r->pool, "proxy:", backend, r->uri, NULL);
    r->handler = "proxy-server";
    r->proxyreq = PROXYREQ_REVERSE;

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r, APLOGNO(01005)
                  "proxy_express: rewritten as: %s", r->filename);

    ap_set_module_config(r->request_config, &proxy_express_module,
                         apr_pstrcat(r->pool, backend, "/", NULL));
    return OK;
}

static const command_rec command_table[] = {
    AP_INIT_FLAG("ProxyExpressEnable", set_enabled, NULL, RSRC_CONF,
                 "Enable the ProxyExpress functionality"),
    AP_INIT_TAKE1("ProxyExpressDBMFile", set_dbmfile, NULL, RSRC_CONF,
                  "Location of ProxyExpressDBMFile file"),
    AP_INIT_TAKE1("ProxyExpressDBMType", set_dbmtype, NULL, RSRC_CONF,
                  "Type of ProxyExpressDBMFile file"),
    { NULL }
};

static void register_hooks(apr_pool_t *p)
{
    ap_hook_check_config(check_config, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_translate_name(xlate_name, NULL, NULL, APR_HOOK_FIRST);
    ap_hook_insert_filter(insert_filter, NULL, NULL, APR_HOOK_MIDDLE);
    reverse_map_filter_handle =
        ap_register_output_filter("PROXY_EXPRESS_REVERSE_MAP",
                                  reverse_map_filter, NULL,
                                  AP_FTYPE_RESOURCE);
}

/* the main config structure */

AP_DECLARE_MODULE(proxy_express) =
{
    STANDARD20_MODULE_STUFF,
    NULL,           /* create per-dir config structures */
    NULL,           /* merge  per-dir config structures */
    server_create,  /* create per-server config structures */
    server_merge,   /* merge  per-server config structures */
    command_table,  /* table of config file commands */
    register_hooks  /* register hooks */
};
