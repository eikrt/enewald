#!/bin/busybox sh
set -eu
trap '/bin/busybox poweroff -f' EXIT
export PATH=/bin
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mkdir -p /nix/store /job /build /tmp
/bin/busybox mount -t squashfs -o ro /dev/vda /nix/store
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L job /job
# The host writes these shell assignments with each argument individually quoted.
. /job/settings
export PATH="$toolchain/bin:/bin"
export HOME=/tmp LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1
export CC="$toolchain/bin/aarch64-unknown-linux-musl-gcc"
export LD="$toolchain/bin/aarch64-unknown-linux-musl-ld"
export AR="$toolchain/bin/aarch64-unknown-linux-musl-ar"
export RANLIB="$toolchain/bin/aarch64-unknown-linux-musl-ranlib"
export NM="$toolchain/bin/aarch64-unknown-linux-musl-nm"
export STRIP="$toolchain/bin/aarch64-unknown-linux-musl-strip"
export CFLAGS='-O2 -g0' LDFLAGS=-static
cd /build
/bin/busybox tar -xzf /job/source.tar.gz --strip-components=1
/bin/sh ./configure --prefix=/usr "$@"
make -j2
if [ "$check" = 1 ]; then
  make check
fi
make install DESTDIR=/build/install
cp "/build/install/usr/bin/$program" /job/program
printf 'ok\n' > /job/result
/bin/busybox sync
