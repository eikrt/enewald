# Provision the aarch64 FreeBSD cross SDK for the native build VM.
# nix-build bootstrap/freebsd-sdk-seed.nix --no-out-link
{ nixpkgsPath ? null }:
let
  lock = builtins.fromJSON (builtins.readFile ../enewald.lock);
  source = if nixpkgsPath != null then nixpkgsPath else builtins.fetchTarball {
    name = "source";
    inherit (lock.nixpkgs) url;
    sha256 = lock.nixpkgs.narHash;
  };
  target = import source {
    localSystem = "aarch64-linux";
    crossSystem.config = "aarch64-unknown-freebsd";
    config.allowUnsupportedSystem = true;
    overlays = [ (final: prev: {
      freebsd = final.callPackage ../../enewaldpkgs/freebsd-bootstrap { inherit (prev) freebsd; };
    }) ];
  };
  host = target.buildPackages;
  tools = host.symlinkJoin {
    name = "enewald-freebsd-sdk-tools-aarch64-linux";
    paths = [
      target.stdenv.cc
      host.gnumake
      host.freebsd.makeMinimal
      host.bash
      host.coreutils
      host.gnused
      host.gawk
      host.gnugrep
      host.findutils
      host.diffutils
      host.gnutar
      host.gzip
      host.bzip2
      host.xz
      host.file
      host.patch
      host.m4
      host.byacc
      host.bison
      host.flex
      host.lua
      host.dtc
      host.perl
      host.pkg-config-unwrapped
      host.autoconf
      host.automake
      host.libtool
      host.gettext
      host.cmake
      host.meson
      host.ninja
      host.python3
      host.freebsd.install
      host.freebsd.gencat
      host.freebsd.lorder
      host.freebsd.vtfontcvt
      host.freebsd.elfcopy
      host.freebsd.config
      host.freebsd.rpcgen
      host.freebsd.file2c
      host.freebsd.bintrans
      host.freebsd.xargs-j
      host.freebsd.kldxref
      host.freebsd.ctfconvert
      host.freebsd.ctfmerge
    ];
  };
  closure = host.closureInfo { rootPaths = [ tools host.stdenv.cc host.gnu-config ]; };
in
host.runCommand "enewald-freebsd-sdk-seed-aarch64-linux" {
  nativeBuildInputs = [ host.squashfsTools ];
  __structuredAttrs = true;
  unsafeDiscardReferences.out = true;
  allowedReferences = [ ];
} ''
  mkdir -p "$TMPDIR/store" "$out"
  while IFS= read -r path; do
    cp -a --reflink=auto "$path" "$TMPDIR/store/"
  done < ${closure}/store-paths
  env -u SOURCE_DATE_EPOCH mksquashfs "$TMPDIR/store" "$out/store.squashfs" -noappend -all-root \
    -all-time 1 -mkfs-time 1 -no-xattrs -comp zstd -processors "$NIX_BUILD_CORES"
  basename ${tools} > "$out/toolchain"
  basename ${host.stdenv.cc} > "$out/host-cc"
  basename ${host.gnu-config} > "$out/gnu-config"
''
