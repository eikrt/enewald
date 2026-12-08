# Provision the binary bootstrap seed consumed by the native Autotools VM.
# nix-build bootstrap/autotools-seed.nix --no-out-link
let
  lock = builtins.fromJSON (builtins.readFile ../enewald.lock);
  source = builtins.fetchTarball {
    name = "source";
    inherit (lock.nixpkgs) url;
    sha256 = lock.nixpkgs.narHash;
  };
  pkgs = import source { localSystem = "aarch64-linux"; };
  tools = pkgs.symlinkJoin {
    name = "enewald-autotools-tools-aarch64-linux";
    paths = [
      pkgs.pkgsStatic.stdenv.cc pkgs.bash pkgs.coreutils pkgs.gnumake
      pkgs.gnused pkgs.gnugrep pkgs.gawk pkgs.diffutils pkgs.findutils
    ];
  };
  closure = pkgs.closureInfo { rootPaths = [ tools ]; };
in
pkgs.runCommand "enewald-autotools-seed-aarch64-linux" {
  nativeBuildInputs = [ pkgs.squashfsTools ];
  __structuredAttrs = true;
  # Store paths in the image resolve against the copy mounted inside the VM.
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
''
