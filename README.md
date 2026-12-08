# enewald

<p align="center">
  <img src="logo.png" alt="enewald logo" width="240"><br>
  <a href="https://github.com/eikrt/enewaldpkgs">Enewald packages</a> · <a href="https://github.com/eikrt/fate">Enewald CI</a>
</p>

enewald is a prototype for building packages and bootable systems from declarative Lua configurations. It combines typed, Gentoo-style USE flags with pinned nixpkgs packages, native Lua recipes, and a Nix-compatible store. **enewaldOS** is the operating system built with it, based on FreeBSD and OpenRC.

- **Configure packages in Lua.** Compose profiles, set typed options, and validate constraints before building. Use packages from nixpkgs or recipes from `enewaldpkgs/by-name` in the same configuration.
- **Reuse builds.** Unmodified nixpkgs packages retain their upstream store paths and can use upstream substitutes when available. When replacing a library, enewald can reuse dependent binaries by rewriting their store references if its ABI checks pass. Use `--cutoff rebuild` to rebuild dependents after a replacement.
- **Build across architectures.** Select a build platform and cross target from the same configuration. Build through Nix or use enewald's native store and the Snix-based `enewald-eval` helper.
- **Build and update enewaldOS.** Generate a bootable image, install it, and switch or roll back system generations.

## Quick start

From the repository root, use Nix to build the CLI and evaluate the Hello example. The example applies profiles and package overrides to GNU Hello and includes an unmodified `jq`.

```sh
nix-shell --run 'cargo build --locked --bin enewald'
./target/debug/enewald eval examples/hello/config.lua --lua-only --json
./target/debug/enewald build examples/hello/config.lua --dry-run
```

`--lua-only` prints the resolved flags and package specification. The dry run evaluates the pinned nixpkgs and reports what would be built or fetched. Drop `--dry-run` to build the packages, and add `-o result` to create result links.

## Boot a native Linux initramfs

The [native initramfs configuration](examples/native-initramfs/config.lua) selects only the `enewald` repository. Its packages come from the pinned recipe collection. Enewald fetches the pinned BusyBox and Linux kernel seeds from signed caches. When Hello is missing, it verifies the source archive and uses the pinned Autotools toolchain in an offline aarch64 Linux VM. It runs the recipe's tests and packages a static `/bin/hello`. The build uses a compiled Enewald CLI and `qemu-system-aarch64` with 9p support for source builds.

```sh
export ENEWALD_STORE_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/enewald/native-store"
./target/debug/enewald build examples/native-initramfs/config.lua -o result-native-initramfs
./result-native-initramfs/bin/run-enewald-vm
```

Run `/bin/hello` at the BusyBox prompt and type `exit` to power off. `enewald run examples/native-initramfs/config.lua` builds and launches it in one step. Use `--publish` to publish Hello and the image as separate cache entries. On another machine that trusts that cache, Enewald substitutes Hello before assembling the image. Source builds and assembly run without Nix or Snix. Use `--recipes ../enewaldpkgs` while editing the working-tree recipes. For a standalone native lock, `enewald lock --without-nixpkgs --recipes ../enewaldpkgs` pins the recipe tree without resolving nixpkgs.

## Boot enewaldOS in QEMU

The demo ISO uses an `aarch64-linux` builder to cross-compile for `aarch64-freebsd`. You’ll need access to that builder and `qemu-system-aarch64` with AArch64 UEFI firmware on the machine running the VM.

```sh
./target/debug/enewald run examples/freebsd-iso/config.lua
```

The [machine configuration](machines/enewaldos/config.lua) and [installer entry point](machines/enewaldos/install.lua) use the seed binary pinned in `enewald.lock`. The demo ISO is a starting point for checkouts without access to the project’s seed cache.

## Explore the repository

- [Architecture diagram](architecture.svg) shows how a Lua configuration becomes Nix derivations, packages, and bootable generations.
- [Examples](examples/) cover typed flags, native recipes, ABI cutoff, and FreeBSD images.
- [Native package recipes](../enewaldpkgs/by-name/) include GNU Hello, cowsay, and fastfetch.
- [Bootstrap scripts](bootstrap/) exercise self-hosting and check reproducibility.

## License

- `enewald` (the root crate) is licensed under the MIT License; see [LICENSE](LICENSE).
- `enewald-eval` (`eval/`), a separate subprocess that links Snix (`snix-eval` and `nix-compat`) and ports store builtins from `snix-glue`, is licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`); see [eval/LICENSE](eval/LICENSE).
