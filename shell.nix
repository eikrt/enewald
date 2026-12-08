# Development shell: Rust toolchain and C compiler from nixpkgs (the vendored Lua
# is built with cc), independent of the host's Xcode/CLT installation.
# nixpkgs comes from enewald.lock, the same pin enewald evaluates against.
let
  lock = (builtins.fromJSON (builtins.readFile ./enewald.lock)).nixpkgs;
  nixpkgs = builtins.fetchTarball { name = "source"; url = lock.url; sha256 = lock.narHash; };
in
{ pkgs ? import nixpkgs { } }:
pkgs.mkShell {
  packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.rustfmt ];
}
