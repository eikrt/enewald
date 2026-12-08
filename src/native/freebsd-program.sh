#!/bin/busybox sh
set -eu
trap '/bin/busybox poweroff -f' EXIT
export PATH=/bin
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox ln -sf /proc/self/fd /dev/fd
/bin/busybox mkdir -p /mnt/sdk /nix/store /job /build /tmp/bb
/bin/busybox mount -t squashfs -o ro /dev/vda /mnt/sdk
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L job /job
/bin/busybox --install -s /tmp/bb

# Minimal BSD-compatible install wrapper over coreutils/busybox for bmake.
cat > /tmp/bb/binstall-wrap <<'EOF'
#!/bin/busybox sh
set -eu
mode=
dir_mode=0
link_mode=
while [ $# -gt 0 ]; do
  case "$1" in
    -C|-S|-U|-s|-p|-c|-b|-v) shift ;;
    -d) dir_mode=1; shift ;;
    -m) mode="$2"; shift 2 ;;
    -m*) mode="${1#-m}"; shift ;;
    -l) link_mode="$2"; shift 2 ;;
    -l*) link_mode="${1#-l}"; shift ;;
    -o|-g|-f|-T|-B|-D|-M|-N|-h|-a) shift 2 ;;
    -o*|-g*|-f*|-T*|-B*|-M*|-N*|-h*|-a*) shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done
if [ "$dir_mode" = 1 ]; then
  for d in "$@"; do
    mkdir -p "$d"
    [ -n "$mode" ] && chmod "$mode" "$d"
  done
  exit 0
fi
if [ -n "$link_mode" ]; then
  src="$1"
  dst="$2"
  mkdir -p "$(dirname "$dst")"
  case "$link_mode" in
    *s*) ln -sf "$src" "$dst" ;;
    *) ln -f "$src" "$dst" ;;
  esac
  exit 0
fi
eval "dst=\${$#}"
is_dir=0
case "$dst" in
  */) is_dir=1 ;;
esac
if [ -d "$dst" ] || [ $# -gt 2 ]; then
  is_dir=1
fi
if [ "$is_dir" = 1 ]; then
  mkdir -p "$dst"
  while [ $# -gt 1 ]; do
    src="$1"
    shift
    target="$dst/$(basename "$src")"
    cp -f "$src" "$target"
    [ -n "$mode" ] && chmod "$mode" "$target"
  done
else
  src="$1"
  mkdir -p "$(dirname "$dst")"
  cp -f "$src" "$dst"
  [ -n "$mode" ] && chmod "$mode" "$dst"
fi
EOF
/bin/busybox chmod 755 /tmp/bb/binstall-wrap

. /job/settings

/bin/busybox mount -t tmpfs -o "size=${store_tmpfs_mb:-2048}M" tmpfs /nix/store
for p in /mnt/sdk/*; do
  [ -e "$p" ] || continue
  /bin/busybox ln -s "$p" "/nix/store/$(/bin/busybox basename "$p")"
done

if [ -n "${build_tmpfs_mb:-}" ]; then
  /bin/busybox mount -t tmpfs -o "size=${build_tmpfs_mb}M" tmpfs /build
fi
/bin/busybox mkdir -p /build/source /build/obj /build/debug "$out"

export PATH="$toolchain/bin:/tmp/bb:/bin"
export HOME=/tmp LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1
export BSDSRCDIR=/build/source
export src=/build/source
export MACHINE=arm64 MACHINE_ARCH=aarch64 MACHINE_CPUARCH=aarch64
export STRIPBIN=aarch64-unknown-freebsd-strip
export out debug=/build/debug
export NIX_CFLAGS_COMPILE="${NIX_CFLAGS_COMPILE:-}"
export NIX_LDFLAGS="${NIX_LDFLAGS:-}"
export NIX_ENFORCE_PURITY=0
export NIX_HARDENING_ENABLE=""
export NIX_HARDENING_ENABLE_aarch64_unknown_freebsd=""
if [ -n "${host_cc:-}" ]; then
  export CC_FOR_BUILD="$host_cc/bin/cc"
fi

if [ -f /job/deps.tar ]; then
  cd /nix/store
  /bin/busybox tar -xf /job/deps.tar
fi

DEP_CFLAGS=""
DEP_LDFLAGS=""
has_so_only_dep=0
for dep in ${dep_paths:-}; do
  [ -d "$dep/include" ] && DEP_CFLAGS="$DEP_CFLAGS -isystem $dep/include"
  if [ -d "$dep/lib" ]; then
    DEP_LDFLAGS="$DEP_LDFLAGS -L$dep/lib -Wl,-rpath,$dep/lib"
    has_so=0
    has_a=0
    for f in "$dep"/lib/lib*.so*; do [ -e "$f" ] && has_so=1 && break; done
    for f in "$dep"/lib/lib*.a; do [ -e "$f" ] && has_a=1 && break; done
    if [ "$has_so" = 1 ] && [ "$has_a" = 0 ]; then
      has_so_only_dep=1
    fi
  fi
done
export DEP_CFLAGS DEP_LDFLAGS

cat > /tmp/bb/fbsd-cc <<'EOF'
#!/bin/busybox sh
compile_only=0
for arg in "$@"; do
  case "$arg" in
    -c|-E|-S|-M|-MM|-fsyntax-only) compile_only=1 ;;
  esac
done
if [ "$compile_only" = 1 ]; then
  exec aarch64-unknown-freebsd-clang -Qunused-arguments ${DEP_CFLAGS:-} "$@" ${NIX_CFLAGS_COMPILE:-}
fi
extra_ld=""
for word in ${NIX_LDFLAGS:-}; do
  case "$word" in
    -L*|-l*|-Wl,*|-static|-shared|-pie|-pthread|-rdynamic|-nostdlib) extra_ld="$extra_ld $word" ;;
    *) extra_ld="$extra_ld -Wl,$word" ;;
  esac
done
exec aarch64-unknown-freebsd-clang -Qunused-arguments ${DEP_CFLAGS:-} ${DEP_LDFLAGS:-} -Wl,-rpath,"$out/lib" "$@" ${NIX_CFLAGS_COMPILE:-} $extra_ld
EOF
cat > /tmp/bb/fbsd-cxx <<'EOF'
#!/bin/busybox sh
compile_only=0
for arg in "$@"; do
  case "$arg" in
    -c|-E|-S|-M|-MM|-fsyntax-only) compile_only=1 ;;
  esac
done
if [ "$compile_only" = 1 ]; then
  exec aarch64-unknown-freebsd-clang++ -Qunused-arguments ${DEP_CFLAGS:-} "$@" ${NIX_CFLAGS_COMPILE:-}
fi
extra_ld=""
for word in ${NIX_LDFLAGS:-}; do
  case "$word" in
    -L*|-l*|-Wl,*|-static|-shared|-pie|-pthread|-rdynamic|-nostdlib) extra_ld="$extra_ld $word" ;;
    *) extra_ld="$extra_ld -Wl,$word" ;;
  esac
done
exec aarch64-unknown-freebsd-clang++ -Qunused-arguments ${DEP_CFLAGS:-} ${DEP_LDFLAGS:-} -Wl,-rpath,"$out/lib" "$@" ${NIX_CFLAGS_COMPILE:-} $extra_ld
EOF
cat > /tmp/bb/fbsd-cpp <<'EOF'
#!/bin/busybox sh
exec /tmp/bb/fbsd-cc -E -x c "$@"
EOF
/bin/busybox chmod 755 /tmp/bb/fbsd-cc /tmp/bb/fbsd-cxx /tmp/bb/fbsd-cpp

cd /build/source
/bin/busybox tar -xf /job/source.tar
chmod -R u+w .

if [ -d /job/patches ]; then
  for p in /job/patches/*.patch; do
    [ -f "$p" ] || continue
    patch -p1 --batch --forward < "$p"
  done
fi

if [ -f /job/post-patch.sh ]; then
  (
    cd /build/source
    "$toolchain/bin/bash" -eu /job/post-patch.sh
  )
fi

set -- \
  -m /build/source/share/mk "-j${build_jobs:-2}" \
  SRCTOP=/build/source MACHINE=arm64 MACHINE_ARCH=aarch64 MACHINE_CPUARCH=aarch64 \
  CC=/tmp/bb/fbsd-cc CXX=/tmp/bb/fbsd-cxx CPP=/tmp/bb/fbsd-cpp \
  AR=aarch64-unknown-freebsd-ar RANLIB=aarch64-unknown-freebsd-ranlib \
  LD=aarch64-unknown-freebsd-ld NM=aarch64-unknown-freebsd-nm \
  OBJCOPY=aarch64-unknown-freebsd-objcopy SIZE=aarch64-unknown-freebsd-size \
  LEX=flex YACC=yacc M4=m4 \
  "HOST_SH=$toolchain/bin/bash" \
  EXTERNAL_TOOLCHAIN=yes MK_TESTS=no MK_DEBUG_FILES=no MK_MAN=no MK_PROFILE=no \
  NO_FSCHG=yes MKUNPRIVED=yes \
  __MAKE_CONF=/dev/null SRCCONF=/dev/null LIBC= LIBM=

if [ -n "${CC_FOR_BUILD:-}" ]; then
  set -- "$@" "CC_HOST=$CC_FOR_BUILD"
fi

for dep in ${dep_paths:-}; do
  [ -d "$dep/lib" ] || continue
  for libfile in "$dep"/lib/lib*.a "$dep"/lib/lib*.so; do
    [ -e "$libfile" ] || continue
    base=$(basename "$libfile")
    libname=${base%.a}
    libname=${libname%.so}
    libname=${libname#lib}
    upper=$(printf '%s' "$libname" | tr 'a-z-' 'A-Z_')
    set -- "$@" "LIB${upper}="
  done
done

if [ -f /job/make-flags.sh ]; then
  . /job/make-flags.sh
fi

build_dir="/build/source/$component"

write_make_wrapper() {
  mkdir -p /tmp/bb/post
  {
    echo '#!/bin/busybox sh'
    printf 'exec bmake'
    for arg in "$@"; do
      esc=$(printf '%s' "$arg" | sed "s/'/'\\\\''/g")
      printf " '%s'" "$esc"
    done
    echo ' "$@"'
  } > /tmp/bb/post/make
  chmod 755 /tmp/bb/post/make
}

run_configure() {
  if [ -f /job/configure.sh ]; then
    (
      export PATH="/tmp/bb/post:$PATH"
      cd "$build_dir"
      "$toolchain/bin/bash" -eu /job/configure.sh
    )
  fi
}

run_pre_build() {
  if [ -f /job/pre-build.sh ]; then
    (
      export PATH="/tmp/bb/post:$PATH"
      cd "$build_dir"
      "$toolchain/bin/bash" -eu /job/pre-build.sh
    )
  fi
}

run_post_install() {
  if [ -f /job/post-install.sh ]; then
    (
      export PATH="/tmp/bb/post:$PATH"
      cd "$build_dir"
      "$toolchain/bin/bash" -eu /job/post-install.sh
    )
  fi
}

if [ "$kind" = "program" ]; then
  export MAKEOBJDIR=/build/obj
  set -- "$@" MK_AUTO_OBJ=no MK_PIE=no
  if [ "$has_so_only_dep" = 0 ]; then
    set -- "$@" NO_SHARED=yes
  fi
  write_make_wrapper "$@"
  run_configure
  [ -f /tmp/bb/configure-env.sh ] && . /tmp/bb/configure-env.sh
  run_pre_build
  [ -f /tmp/bb/prebuild-env.sh ] && . /tmp/bb/prebuild-env.sh
  if [ "$has_so_only_dep" = 0 ]; then
    bmake -C "$build_dir" "$@" LDFLAGS=-static all
  else
    bmake -C "$build_dir" "$@" all
  fi
  mkdir -p "$out/bin"
  cp "/build/obj/$program" "$out/bin/$program"
  chmod 755 "$out/bin/$program"
  run_post_install
  cd "$out"
  /bin/busybox tar -cf /job/out.tar .
elif [ "$kind" = "bundle" ]; then
  export MAKEOBJDIRPREFIX=/build/obj
  mkdir -p "$out/bin" "$out/etc" "$out/root" "$out/share"
  set -- "$@" \
    MK_AUTO_OBJ=yes MK_PIE=no NO_SHARED=yes \
    "DESTDIR=$out" BINDIR=/bin SBINDIR=/bin \
    SHAREDIR=/share LOCALEDIR=/share/locale NLSDIR=/share/nls \
    CONFDIR=/etc ROOTDIR=/root \
    INSTALL=/tmp/bb/binstall-wrap STRIP=
  if [ "${skip_includes:-0}" = "1" ]; then
    set -- "$@" MK_INCLUDES=no
  fi
  write_make_wrapper "$@"
  run_configure
  [ -f /tmp/bb/configure-env.sh ] && . /tmp/bb/configure-env.sh
  run_pre_build
  [ -f /tmp/bb/prebuild-env.sh ] && . /tmp/bb/prebuild-env.sh
  bmake -C "$build_dir" "$@" LDFLAGS=-static all
  bmake -C "$build_dir" "$@" LDFLAGS=-static install
  run_post_install
  cd "$out"
  /bin/busybox tar -cf /job/out.tar .
elif [ "$kind" = "stand" ]; then
  export MAKEOBJDIRPREFIX=/build/obj
  mkdir -p "$out/bin"
  set -- "$@" \
    MK_AUTO_OBJ=yes \
    "DESTDIR=$out" BINDIR=/bin BOOTDIR=/bin \
    INSTALL=/tmp/bb/binstall-wrap
  write_make_wrapper "$@"
  run_configure
  [ -f /tmp/bb/configure-env.sh ] && . /tmp/bb/configure-env.sh
  run_pre_build
  [ -f /tmp/bb/prebuild-env.sh ] && . /tmp/bb/prebuild-env.sh
  bmake -C "$build_dir" "$@" all
  bmake -C "$build_dir" "$@" install
  run_post_install
  cd "$out"
  /bin/busybox tar -cf /job/out.tar .
elif [ "$kind" = "kernel" ]; then
  mkdir -p "$out/kernel" /build/debug/lib/debug/kernel
  set -- "$@" \
    MK_AUTO_OBJ=no \
    INSTALL=/tmp/bb/binstall-wrap
  write_make_wrapper "$@"
  run_configure
  [ -f /tmp/bb/configure-env.sh ] && . /tmp/bb/configure-env.sh
  write_make_wrapper "$@"
  run_pre_build
  [ -f /tmp/bb/prebuild-env.sh ] && . /tmp/bb/prebuild-env.sh
  bmake -C "$build_dir" "$@" all
  bmake -C "$build_dir" "$@" install
  run_post_install
  cd "$out"
  /bin/busybox tar -cf /job/out.tar .
else
  export MAKEOBJDIRPREFIX=/build/obj
  mkdir -p "$out/include" "$out/lib" "$out/etc"
  # Emit both shared (.so) and static (.a) archives for FreeBSD base libraries
  # (including SHLIB-only libraries such as libcasper and its services, while
  # keeping explicit SHLIB_NAME loadable modules like pam_*.so shared-only).
  awk '/^\.if defined\(NO_PIC\)/ { print ".if !defined(LIB) && defined(SHLIB) && !defined(SHLIB_NAME)\nLIB= ${SHLIB}\nLIB${SHLIB:tu}?=\nLIB${SHLIB:tu}DIR= ${.CURDIR:S,^${SRCTOP}/,,}\n_DP_${SHLIB}= ${LIBADD}\n.endif" } { print }' \
    /build/source/share/mk/bsd.lib.mk > /build/source/share/mk/bsd.lib.mk.new
  mv /build/source/share/mk/bsd.lib.mk.new /build/source/share/mk/bsd.lib.mk
  set -- "$@" \
    MK_AUTO_OBJ=yes \
    "DESTDIR=$out" INCLUDEDIR=/include LIBDIR=/lib SHLIBDIR=/lib \
    CONFDIR=/etc LIBDATADIR=/lib/data INSTALL=/tmp/bb/binstall-wrap STRIP=
  if [ "${skip_includes:-0}" = "1" ]; then
    set -- "$@" MK_INCLUDES=no
  fi
  write_make_wrapper "$@"
  run_configure
  [ -f /tmp/bb/configure-env.sh ] && . /tmp/bb/configure-env.sh
  run_pre_build
  [ -f /tmp/bb/prebuild-env.sh ] && . /tmp/bb/prebuild-env.sh
  bmake -C "$build_dir" "$@" all
  if [ -f /job/install-targets.sh ]; then
    (
      . /job/install-targets.sh
      bmake -C "$build_dir" "$@"
    )
  else
    bmake -C "$build_dir" "$@" install
  fi
  run_post_install
  cd "$out"
  /bin/busybox tar -cf /job/out.tar .
fi

printf 'ok\n' > /job/result
/bin/busybox sync
