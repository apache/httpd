#!/bin/bash -xe

# The 2.4.x workflow caches ~/root under a key which does not name what is
# in it, and sets CLEAR_CACHE for the jobs which must start afresh.
if test -v CLEAR_CACHE; then
    rm -rf $HOME/root
fi

# The 2.4.x workflow does not set MFLAGS.
: ${MFLAGS=-j2}

: /etc/hosts --
cat /etc/hosts
: -- ends

# ### FIXME: This is a workaround, non-x86 builds have an IPv6
# configuration which somehow breaks the test suite runs.  Appears
# that Apache::Test only configures the server to Listen on 0.0.0.0
# (that is hard-coded), but then Apache::TestSerer::wait_till_is_up()
# tries to connect via ::1, which fails/times out.
if grep ip6-localhost /etc/hosts; then
    sudo sed -i "/ip6-/d" /etc/hosts
    cat /etc/hosts
fi

# Build and install $1 at version $2 into the cached
# $HOME/root/$1-$2, configured with the arguments in $3 and bootstrapped
# with ./buildconf $4, unless it was restored from the cache.  The
# source goes in $HOME/build, which is not cached; it is a git checkout
# or, with TEST_APR_TARBALL, the release tarball.
#
# The cache key covers APR and APR-util together, along with the
# configuration, $CC and, for a branch, the commit which
# gha-resolve-deps.sh resolved it to, so an install restored here is
# usable as-is.  The build uses that same commit, since resolving the
# branch again would race with it moving.
function install_apx() {
    local name=$1
    local version=$2
    local config=$3
    local buildconf=$4
    local prefix=${HOME}/root/${name}-${version}
    local build=${HOME}/build/${name}-${version}
    local giturl=https://github.com/apache/${name}.git
    local ref commit=tarball

    if ! test -v TEST_APR_TARBALL; then
        case ${name}:${version} in
           apr:trunk|apr:*.x) ref=${APR_COMMIT:-refs/heads/${version}} ;;
           apr-util:trunk|apr-util:*.x) ref=${APU_COMMIT:-refs/heads/${version}} ;;
           *) ref=refs/tags/${version} ;;
        esac
    fi

    # Without $ROOTID (see gha-resolve-deps.sh) the cache key does not say
    # what was built, so an install restored here may be stale or built
    # otherwise: pin the ref to a commit, and rebuild unless that commit,
    # the configuration and $CC are those the install was made from.
    if ! test -v ROOTID; then
        if ! test -v TEST_APR_TARBALL; then
            commit=${ref}
            if ! [[ ${commit} =~ ^[0-9a-f]{40}$ ]]; then
                commit=`git ls-remote ${giturl} ${ref} | cut -f1`
                if test -z "$commit"; then
                    : Could not determine latest commit hash for ${ref} in ${giturl} - check branch is valid?
                    exit 1
                fi
                ref=${commit}
            fi
        fi
        grep -q "${version} ${commit} ${config} CC=$CC" ${HOME}/root/.key-${name} || rm -rf ${prefix}
    fi

    if test -d ${prefix}; then
        return 0
    fi

    if test -v TEST_APR_TARBALL; then
        mkdir -p ${HOME}/build
        curl https://archive.apache.org/dist/apr/${name}-${version}.tar.gz |
            tar -C ${HOME}/build -xzf -
        pushd ${build}
    else
        mkdir -p ${build}
        pushd ${build}
        git init -q
        git fetch -q --depth=1 ${giturl} ${ref}
        git checkout -q FETCH_HEAD
        ./buildconf ${buildconf}
    fi
    ./configure --prefix=${prefix} ${config}
    # glibc's C23 const-preserving strrchr() et al trip
    # -Wdiscarded-qualifiers in APR 1.7.x.
    case " ${NOTEST_CFLAGS-} " in
    *" -Werror "*)
        make $MFLAGS NOTEST_CFLAGS="${NOTEST_CFLAGS} -Wno-error=discarded-qualifiers" ;;
    *)
        make $MFLAGS ;;
    esac
    make install
    popd

    if ! test -v ROOTID; then
        echo ${version} ${commit} "${config}" "CC=${CC}" > ${HOME}/root/.key-${name}
    fi
}

# Allow to load $HOME/build/apache/httpd/.gdbinit
echo "add-auto-load-safe-path $HOME/work/httpd/httpd/.gdbinit" >> $HOME/.gdbinit

# Unless either SKIP_TESTING or NO_TEST_FRAMEWORK are set, install
# CPAN modules required to run the Perl test framework.
if ! test -v SKIP_TESTING -o -v NO_TEST_FRAMEWORK; then
    # Clear CPAN cache if necessary
    if [ -v CLEAR_CACHE ]; then rm -rf ~/perl5; fi

    if ! perl -V > perlver; then
        : Perl binary broken
        perl -V
        exit 1
    fi

    # Compare the current "perl -V" output with the output at the time
    # the cache was built; flush the cache if it's changed to avoid
    # failure later when /usr/bin/perl refuses to load a mismatched XS
    # module.
    if ! cmp -s perlver ~/perl5/.perlver; then
        : Purging cache since "perl -V" output has changed
        rm -rf ~/perl5
    fi

    cpanm --local-lib=~/perl5 local::lib && eval $(perl -I ~/perl5/lib/perl5/ -Mlocal::lib)

    pkgs="LWP::Protocol::https                                          \
           LWP::Protocol::AnyEvent::http ExtUtils::Embed Test::More     \
           AnyEvent DateTime HTTP::DAV FCGI                             \
           AnyEvent::WebSocket::Client Apache::Test"

    # CPAN modules are to be used with the system Perl and always with
    # CC=gcc, e.g. for the CC="gcc -m32" case the builds are not correct
    # otherwise.
    CC=gcc cpanm --notest $pkgs
    unset pkgs

    # Cache the perl -V output for future verification.
    mv perlver ~/perl5/.perlver
fi

# For LDAP testing, run slapd listening on port 8389 and populate the
# directory as described in t/modules/ldap.t in the test framework:
if test -v TEST_LDAP -a -x test/perl-framework/scripts/ldap-init.sh; then
    docker build -t httpd_ldap -f test/travis_Dockerfile_slapd.centos test/
    pushd test/perl-framework
       ./scripts/ldap-init.sh
    popd
fi

if test -v TEST_SSL; then
    pushd test/perl-framework
       ./scripts/memcached-init.sh
       ./scripts/redis-init.sh
    popd
fi

# Build the requested version of OpenSSL if it's not already installed
# in the cached ~/root
if test -v TEST_OPENSSL; then
    # The cache key covers $TEST_OPENSSL, $OPENSSL_CONFIG and, for a
    # branch build, the resolved commit, so an install found here is
    # current.  Without $ROOTID it does not, so the commit built is
    # recorded, and a build of a branch is redone if the branch has moved.
    if ! test -v ROOTID; then
        if test -v TEST_OPENSSL_BRANCH -a -f $HOME/root/openssl-is-${TEST_OPENSSL}; then
            latest=`git ls-remote https://github.com/openssl/openssl refs/heads/${TEST_OPENSSL_BRANCH} | cut -f1`
            : Got branch latest commit ${latest}
            if grep -q ^${latest} $HOME/root/openssl-is-${TEST_OPENSSL}; then
                : Cached repos already at ${latest}
            else
                : Forcing rebuild
                rm -f $HOME/root/openssl-is-${TEST_OPENSSL}
            fi
        fi
        test -f $HOME/root/openssl-is-${TEST_OPENSSL} || rm -rf $HOME/root/openssl
    fi

    if ! test -d $HOME/root/openssl; then
        # Any curl in the cache was built against the old OpenSSL.
        rm -rf $HOME/root/curl
        mkdir -p build/openssl
        pushd build/openssl
           if test -v TEST_OPENSSL_BRANCH; then
               git clone --depth=1 -b $TEST_OPENSSL_BRANCH -q https://github.com/openssl/openssl openssl-${TEST_OPENSSL}
               # Build the commit named in the cache key, not whatever
               # the branch tip has become since it was resolved.
               if test -n "${OPENSSL_COMMIT-}"; then
                   git -C openssl-${TEST_OPENSSL} fetch -q --depth=1 origin ${OPENSSL_COMMIT}
                   git -C openssl-${TEST_OPENSSL} checkout -q ${OPENSSL_COMMIT}
               fi
           else
               # Release tags were named OpenSSL_1_1_1w before 3.0.
               case ${TEST_OPENSSL} in
               1.*) tag=OpenSSL_`echo ${TEST_OPENSSL} | tr . _` ;;
               *) tag=openssl-${TEST_OPENSSL} ;;
               esac
               curl -L "https://github.com/openssl/openssl/releases/download/${tag}/openssl-${TEST_OPENSSL}.tar.gz" |
                   tar -xzf -
           fi
           cd openssl-${TEST_OPENSSL}
           # Build with RPATH so ./bin/openssl doesn't require $LD_LIBRARY_PATH.
           # ./config, since before 3.0 ./Configure needs an explicit target.
           ./config --prefix=$HOME/root/openssl \
                       shared no-tests ${OPENSSL_CONFIG} \
                       '-Wl,-rpath=$(LIBRPATH)'
           make $MFLAGS
           make install_sw
           if ! test -v ROOTID; then
               if test -d .git; then
                   : Caching git commit hash:
                   git rev-parse HEAD | tee $HOME/root/openssl-is-${TEST_OPENSSL}
               else
                   touch $HOME/root/openssl-is-${TEST_OPENSSL}
               fi
           fi
       popd
    fi

    # Point APR/APR-util at the installed version of OpenSSL.
    if test -v APU_VERSION; then
        APU_CONFIG="${APU_CONFIG} --with-openssl=$HOME/root/openssl"
    elif test -v APR_VERSION; then
        APR_CONFIG="${APR_CONFIG} --with-openssl=$HOME/root/openssl"
    else
        : Non-system APR/APR-util must be used to build with OpenSSL to avoid mismatch with system libraries
        exit 1
    fi
fi

# Build the requested version of nghttp2 if it's not already installed
# in the cached ~/root; the nghttp/h2load tools come from the package.
if test -v TEST_NGHTTP2; then
    if ! test -d $HOME/root/nghttp2; then
        mkdir -p build/nghttp2
        pushd build/nghttp2
           curl -L "https://github.com/nghttp2/nghttp2/releases/download/v${TEST_NGHTTP2}/nghttp2-${TEST_NGHTTP2}.tar.xz" |
               tar -xJf -
           cd nghttp2-${TEST_NGHTTP2}
           ./configure --prefix=$HOME/root/nghttp2 --enable-lib-only
           make $MFLAGS
           make install
        popd
    fi

    : -- Using nghttp2 from $HOME/root/nghttp2 --
    grep -H '^Version' $HOME/root/nghttp2/lib/pkgconfig/libnghttp2.pc
fi

# For --enable-http3, build ngtcp2 with its OpenSSL crypto helper,
# if it's not already installed in the cached ~/root. The packaged one
# is too old for mod_http3.
if [[ ${CONFIG-} == *--enable-http3* ]]; then
    if ! test -d $HOME/root/ngtcp2; then
        mkdir -p build/ngtcp2
        pushd build/ngtcp2
           curl -L "https://github.com/ngtcp2/ngtcp2/releases/download/v${NGTCP2_VERSION}/ngtcp2-${NGTCP2_VERSION}.tar.xz" |
               tar -xJf -
           cd ngtcp2-${NGTCP2_VERSION}
           ./configure --prefix=$HOME/root/ngtcp2 --enable-lib-only --with-openssl
           make $MFLAGS
           make install
        popd
    fi

    : -- Using ngtcp2 from $HOME/root/ngtcp2 --
    grep -H '^Version' $HOME/root/ngtcp2/lib/pkgconfig/libngtcp2_crypto_ossl.pc
fi

# Build the requested version of curl if it's not already installed in
# the cached ~/root.  With TEST_CURL it is built against the OpenSSL
# built above, if any, as a shared library for mod_md to link against;
# the system libcurl links against the system OpenSSL.  With
# TEST_CURL_H3 it is a static build with HTTP/3, over OpenSSL's QUIC
# stack and the packaged libnghttp3, since the packaged curl has no
# HTTP/3.
if test -v TEST_CURL -o -v TEST_CURL_H3; then
    if test -v TEST_CURL_H3; then
        curl_version=${TEST_CURL_H3}
        curl_config="--disable-shared --with-openssl-quic --with-nghttp3"
    else
        curl_version=${TEST_CURL}
        # libldap would bring a second TLS library into mod_md.
        curl_config="--disable-ldap"
    fi
    curl_pcpath=${PKG_CONFIG_PATH-}
    curl_ldflags=${LDFLAGS-}
    if test -v TEST_OPENSSL; then
        # The OpenSSL libdir is lib or lib64, depending on the version.
        # Found through pkg-config, so that this does not depend on
        # where a given curl release looks under --with-openssl=PATH.
        curl_pcpath="$HOME/root/openssl/lib/pkgconfig:$HOME/root/openssl/lib64/pkgconfig${curl_pcpath:+:}${curl_pcpath}"
        curl_ldflags="${curl_ldflags} -Wl,-rpath,$HOME/root/openssl/lib -Wl,-rpath,$HOME/root/openssl/lib64"
    fi

    # Without $ROOTID the cache key does not name the version.
    if ! test -v ROOTID; then
        test -f $HOME/root/curl/.is-${curl_version} || rm -rf $HOME/root/curl
    fi

    if ! test -x $HOME/root/curl/bin/curl; then
        mkdir -p build/curl
        pushd build/curl
           curl -L "https://curl.se/download/curl-${curl_version}.tar.xz" |
               tar -xJf -
           cd curl-${curl_version}
           PKG_CONFIG_PATH="${curl_pcpath}" LDFLAGS="${curl_ldflags}" \
               ./configure --prefix=$HOME/root/curl --with-openssl \
                       --without-libpsl ${curl_config}
           make $MFLAGS
           make install
           touch $HOME/root/curl/.is-${curl_version}
        popd
    fi

    : -- Using curl from $HOME/root/curl --
    $HOME/root/curl/bin/curl -V

    if test -v TEST_CURL -a -v TEST_OPENSSL; then
        ldd $HOME/root/curl/lib/libcurl.so | grep --color=always 'lib\(ssl\|crypto\)'
        if ! ldd $HOME/root/curl/lib/libcurl.so | grep -q "libssl.* $HOME/root/openssl/lib"; then
            : libcurl is not linked against the OpenSSL built from source
            exit 1
        fi
    fi
fi

if test -v APR_VERSION; then
    install_apx apr ${APR_VERSION} "${APR_CONFIG}"
    ldd $HOME/root/apr-${APR_VERSION}/lib/libapr-?.so || true
    APU_CONFIG="$APU_CONFIG --with-apr=$HOME/root/apr-${APR_VERSION}"
fi

if test -v APU_VERSION; then
    install_apx apr-util ${APU_VERSION} "${APU_CONFIG}" --with-apr=$HOME/build/apr-${APR_VERSION}
    ldd $HOME/root/apr-util-${APU_VERSION}/lib/libaprutil-?.so || true
fi

# Since librustls is not a package (yet) on any platform, we
# build the version we want from source
if test -v TEST_MOD_TLS -a -v RUSTLS_VERSION; then
    if ! test -d $HOME/root/rustls; then
        RUSTLS_HOME="$HOME/build/rustls-ffi"
        git clone -q --depth=1 -b "$RUSTLS_VERSION" https://github.com/rustls/rustls-ffi.git "$RUSTLS_HOME"
        pushd "$RUSTLS_HOME"
            make install DESTDIR="$HOME/root/rustls"
        popd
    fi
fi

if test -v PHP_FPM -a ! -v SKIP_TESTING; then
    # Sanity test the php-fpm executable exists.
    $PHP_FPM --version || exit 1
fi
