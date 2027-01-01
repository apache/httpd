
APACHE_MODPATH_INIT(arch/unix)

if ap_mpm_is_enabled "simple" \
   || ap_mpm_is_enabled "worker" \
   || ap_mpm_is_enabled "event" \
   || ap_mpm_is_enabled "motorz" \
   || ap_mpm_is_enabled "prefork"; then
    unixd_mods_enable=yes
else
    unixd_mods_enable=no
fi

APACHE_MODULE(unixd, unix specific support, , , $unixd_mods_enable)
APACHE_MODULE(privileges, Per-virtualhost Unix UserIDs and enhanced security for Solaris, , , no, [
  AC_CHECK_HEADERS(priv.h, [ap_HAVE_PRIV_H="yes"], [ap_HAVE_PRIV_H="no"])
  if test $ap_HAVE_PRIV_H = "no"; then
    AC_MSG_WARN([Your system does not support privileges.])
    enable_privileges="no"
  fi
])

APACHE_MODULE(landlock, Landlock filesystem sandbox for unprivileged processes (Linux), , , no, [
  AC_CACHE_CHECK([for Landlock support], [ac_cv_landlock], [
    AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[#include <sys/syscall.h>
#include <linux/landlock.h>]], [[
      return __NR_landlock_create_ruleset + __NR_landlock_add_rule
             + __NR_landlock_restrict_self + LANDLOCK_CREATE_RULESET_VERSION;
    ]])], [ac_cv_landlock=yes], [ac_cv_landlock=no])])
  if test "$ac_cv_landlock" = "no"; then
    AC_MSG_WARN([Your system does not support Landlock.])
    enable_landlock="no"
  else
    AC_DEFINE(HAVE_LANDLOCK, 1, [Defined if mod_landlock is built])
  fi
])

APACHE_MODULE(systemd, Systemd support, , , no, [
  if test "${ac_cv_header_systemd_sd_daemon_h}" = "no" || test -z "${SYSTEMD_LIBS}"; then
    AC_MSG_WARN([Your system does not support systemd.])
    enable_systemd="no"
  else
    AC_CHECK_LIB(selinux, is_selinux_enabled, [
      AC_DEFINE(HAVE_SELINUX, 1, [Defined if SELinux is supported])
      APR_ADDTO(MOD_SYSTEMD_LDADD, [-lselinux])
    ])

    APR_ADDTO(MOD_SYSTEMD_LDADD, [$SYSTEMD_LIBS])
  fi
])

APR_ADDTO(INCLUDES, [-I\$(top_srcdir)/$modpath_current])

APACHE_MODPATH_FINISH

