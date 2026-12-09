# enewald itself (bootstrap2.md, Phase 1), from the locked nixpkgs' rustc and
# the crates pinned in Cargo.lock (each fetched by its checksum).
#
# `src` is the repo, passed from Lua as `std.source(".")`: the git-tracked
# files only (no target/, no disk images). At run time enewald drives the
# host's Nix (nix-instantiate, nix-store, nix-build) and git from PATH, so
# those are not wrapped in: it must talk to the store's own daemon.
{
  lib,
  rustPlatform,
  src ? throw "enewald: pass the source tree, e.g. nixpkgs.enewald:override{ src = std.source(\".\") }",
}:
let
  manifest = (lib.importTOML (src + "/Cargo.toml")).package;
in
rustPlatform.buildRustPackage {
  pname = manifest.name;
  inherit (manifest) version;
  inherit src;
  cargoLock = {
    lockFile = src + "/Cargo.lock";
    # Snix (enewald-eval's evaluator) is a git dependency, pinned in eval/Cargo.toml.
    outputHashes = let snix = "sha256-OsyPBdabv7ey+i0MSoUXODtdYCI3+1kf41JbwWBQ82c="; in {
      "nix-compat-0.1.0" = snix;
      "snix-eval-0.1.0" = snix;
      "snix-eval-builtin-macros-0.0.1" = snix;
    };
  };
  # Panic locations embed the vendored crates' source paths. On darwin they are
  # under a build directory with a random name (/nix/var/nix/builds/nix-<pid>-
  # <random>), which made two builds differ (and with them the Mach-O UUID and
  # the code signature). Linux builds in a fixed /build, so remap to that.
  preBuild = ''
    export RUSTFLAGS="''${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$NIX_BUILD_TOP=/build"
  '';
  # The tests that need Nix or a builder are #[ignore]d; the rest are pure
  # (generated_configs_evaluate reads the locked recipes path from the host store and runs git).
  doCheck = true;
  checkFlags = [ "--skip=install::tests::generated_configs_evaluate" ];
  meta = {
    description = "Source-based, purely functional OS tooling";
    # enewald itself is MIT; the bundled enewald-eval subprocess links Snix (GPL-3.0-only).
    license = [ lib.licenses.mit lib.licenses.gpl3Only ];
    mainProgram = "enewald";
    platforms = lib.platforms.unix;
  };
}
