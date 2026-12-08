#!/bin/busybox sh
set -eu
trap '/bin/busybox poweroff -f' EXIT
export PATH=/bin
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox ln -sf /proc/self/fd /dev/fd
/bin/busybox mkdir -p /mnt/sdk /nix/store /job /build /tmp/bb /tmp/bb/cross
/bin/busybox mount -t squashfs -o ro /dev/vda /mnt/sdk
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L job /job
/bin/busybox --install -s /tmp/bb

. /job/settings

/bin/busybox mount -t tmpfs -o "size=${store_tmpfs_mb:-2048}M" tmpfs /nix/store
for p in /mnt/sdk/*; do
  [ -e "$p" ] || continue
  /bin/busybox ln -s "$p" "/nix/store/$(/bin/busybox basename "$p")"
done

if [ -n "${build_tmpfs_mb:-}" ]; then
  /bin/busybox mount -t tmpfs -o "size=${build_tmpfs_mb}M" tmpfs /build
fi
/bin/busybox mkdir -p /build/src /build/tmp "$out"

if [ -f /job/deps.tar ]; then
  cd /nix/store
  /bin/busybox tar -xf /job/deps.tar
fi

export PATH="/tmp/bb/cross:$toolchain/bin:/tmp/bb:/bin"
for _nc in /mnt/sdk/*-ncurses-*/bin; do
  if [ -x "$_nc/tic" ]; then
    export PATH="$PATH:$_nc"
    break
  fi
done
export HOME=/build/tmp LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1
export buildPlatform=aarch64-unknown-linux-gnu
export buildInputs="${dep_paths:-}"
export NIX_BUILD_TOP=/build TMPDIR=/build/tmp TEMPDIR=/build/tmp TMP=/build/tmp TEMP=/build/tmp
export NIX_BUILD_CORES="${build_jobs:-2}"
export NIX_ENFORCE_PURITY=0
export NIX_HARDENING_ENABLE=""
export NIX_HARDENING_ENABLE_aarch64_unknown_freebsd=""
export ACLOCAL_PATH="$toolchain/share/aclocal"
export out

if [ -n "${host_cc:-}" ]; then
  export CC_FOR_BUILD="$host_cc/bin/cc"
  export HOSTCC="$host_cc/bin/cc"
  export BUILD_CC="$host_cc/bin/cc"
  export CXX_FOR_BUILD="$host_cc/bin/c++"
  export AR_FOR_BUILD="$host_cc/bin/ar"
  export RANLIB_FOR_BUILD="$host_cc/bin/ranlib"
  export LD_FOR_BUILD="$host_cc/bin/ld"
fi

SDK_LDFLAGS=""
if [ -f "$toolchain/nix-support/propagated-target-target-deps" ]; then
  for p in $(cat "$toolchain/nix-support/propagated-target-target-deps"); do
    [ -d "$p/lib" ] && SDK_LDFLAGS="$SDK_LDFLAGS -L$p/lib"
    if [ -f "$p/nix-support/propagated-build-inputs" ]; then
      for p2 in $(cat "$p/nix-support/propagated-build-inputs"); do
        [ -d "$p2/lib" ] && SDK_LDFLAGS="$SDK_LDFLAGS -L$p2/lib"
      done
    fi
  done
fi
export SDK_LDFLAGS

DEP_CFLAGS=""
DEP_LDFLAGS=""
PKG_CONFIG_PATH=""
CMAKE_PREFIX_PATH=""
for dep in ${dep_paths:-}; do
  [ -d "$dep/include" ] && DEP_CFLAGS="$DEP_CFLAGS -isystem $dep/include"
  if [ -d "$dep/lib" ]; then
    DEP_LDFLAGS="$DEP_LDFLAGS -L$dep/lib -Wl,-rpath,$dep/lib"
  fi
  if [ -d "$dep/lib/pkgconfig" ]; then
    PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+$PKG_CONFIG_PATH:}$dep/lib/pkgconfig"
  fi
  if [ -d "$dep/share/pkgconfig" ]; then
    PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+$PKG_CONFIG_PATH:}$dep/share/pkgconfig"
  fi
  CMAKE_PREFIX_PATH="${CMAKE_PREFIX_PATH:+$CMAKE_PREFIX_PATH;}$dep"
done
export DEP_CFLAGS DEP_LDFLAGS PKG_CONFIG_PATH CMAKE_PREFIX_PATH

cat > /tmp/bb/cross/aarch64-unknown-freebsd-cc <<EOF
#!/bin/busybox sh
if [ \$# -eq 1 ]; then
  case "\$1" in
    --version|-dumpmachine|-dumpversion|-v)
      exec "$toolchain/bin/aarch64-unknown-freebsd-clang" "\$@"
      ;;
  esac
fi
compile_only=0
for arg in "\$@"; do
  case "\$arg" in
    -c|-E|-S|-M|-MM|-fsyntax-only) compile_only=1 ;;
  esac
done
if [ "\$compile_only" = 1 ]; then
  exec "$toolchain/bin/aarch64-unknown-freebsd-clang" -Qunused-arguments \${DEP_CFLAGS:-} "\$@" \${NIX_CFLAGS_COMPILE:-}
fi
extra_ld=""
for word in \${NIX_LDFLAGS:-}; do
  case "\$word" in
    -L*|-l*|-Wl,*|-static|-shared|-pie|-pthread|-rdynamic|-nostdlib) extra_ld="\$extra_ld \$word" ;;
    *) extra_ld="\$extra_ld -Wl,\$word" ;;
  esac
done
exec "$toolchain/bin/aarch64-unknown-freebsd-clang" -Qunused-arguments \${DEP_CFLAGS:-} \${DEP_LDFLAGS:-} \${SDK_LDFLAGS:-} -Wl,-rpath,"\$out/lib" "\$@" \${NIX_CFLAGS_COMPILE:-} \$extra_ld
EOF

cat > /tmp/bb/cross/aarch64-unknown-freebsd-c++ <<EOF
#!/bin/busybox sh
if [ \$# -eq 1 ]; then
  case "\$1" in
    --version|-dumpmachine|-dumpversion|-v)
      exec "$toolchain/bin/aarch64-unknown-freebsd-clang++" "\$@"
      ;;
  esac
fi
compile_only=0
for arg in "\$@"; do
  case "\$arg" in
    -c|-E|-S|-M|-MM|-fsyntax-only) compile_only=1 ;;
  esac
done
if [ "\$compile_only" = 1 ]; then
  exec "$toolchain/bin/aarch64-unknown-freebsd-clang++" -Qunused-arguments \${DEP_CFLAGS:-} "\$@" \${NIX_CFLAGS_COMPILE:-}
fi
extra_ld=""
for word in \${NIX_LDFLAGS:-}; do
  case "\$word" in
    -L*|-l*|-Wl,*|-static|-shared|-pie|-pthread|-rdynamic|-nostdlib) extra_ld="\$extra_ld \$word" ;;
    *) extra_ld="\$extra_ld -Wl,\$word" ;;
  esac
done
exec "$toolchain/bin/aarch64-unknown-freebsd-clang++" -Qunused-arguments \${DEP_CFLAGS:-} \${DEP_LDFLAGS:-} \${SDK_LDFLAGS:-} -Wl,-rpath,"\$out/lib" "\$@" \${NIX_CFLAGS_COMPILE:-} \$extra_ld
EOF

cat > /tmp/bb/cross/aarch64-unknown-freebsd-cpp <<'EOF'
#!/bin/busybox sh
exec /tmp/bb/cross/aarch64-unknown-freebsd-cc -E -x c "$@"
EOF

ln -sf /tmp/bb/cross/aarch64-unknown-freebsd-cc /tmp/bb/cross/aarch64-unknown-freebsd-clang
ln -sf /tmp/bb/cross/aarch64-unknown-freebsd-c++ /tmp/bb/cross/aarch64-unknown-freebsd-clang++
ln -sf /tmp/bb/cross/aarch64-unknown-freebsd-cc /tmp/bb/cross/aarch64-unknown-freebsd-gcc
ln -sf /tmp/bb/cross/aarch64-unknown-freebsd-c++ /tmp/bb/cross/aarch64-unknown-freebsd-g++
chmod 755 /tmp/bb/cross/aarch64-unknown-freebsd-cc /tmp/bb/cross/aarch64-unknown-freebsd-c++ /tmp/bb/cross/aarch64-unknown-freebsd-cpp

export CC=aarch64-unknown-freebsd-cc
export CXX=aarch64-unknown-freebsd-c++
export CPP=aarch64-unknown-freebsd-cpp
export LD=aarch64-unknown-freebsd-ld
export AR=aarch64-unknown-freebsd-ar
export RANLIB=aarch64-unknown-freebsd-ranlib
export NM=aarch64-unknown-freebsd-nm
export STRIP=aarch64-unknown-freebsd-strip
export OBJCOPY=aarch64-unknown-freebsd-objcopy
export READELF=aarch64-unknown-freebsd-readelf
export SIZE=aarch64-unknown-freebsd-size
export STRINGS=aarch64-unknown-freebsd-strings
export PKG_CONFIG=pkg-config
export SHELL="$toolchain/bin/bash"
export CONFIG_SHELL="$toolchain/bin/bash"

"$toolchain/bin/bash" -eu /job/run-build.sh

cd "$out"
/bin/busybox tar -cf /job/out.tar .
printf 'ok\n' > /job/result
/bin/busybox sync
