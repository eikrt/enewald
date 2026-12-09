# enewald

<p align="center">
  <img src="logo.png" alt="enewald logo" width="240"><br>
  <a href="https://github.com/eikrt/enewaldpkgs">Enewald packages</a> · <a href="https://github.com/eikrt/fate">Enewald CI</a>
</p>

enewald is a prototype for building packages and bootable systems from declarative Lua configurations. It combines typed, Gentoo-style USE flags with pinned nixpkgs packages, native Lua recipes, ABI-aware rebuild cutoffs, and a Nix-compatible store. **enewaldOS** is the operating system built with it, based on FreeBSD and OpenRC.

## Features

- **Declarative, sandboxed Lua configuration.** Write configs in a deterministic, restricted Lua 5.4 environment with content-hashed `require`, deep-frozen tables, `std.path`, and git-tracked `std.source`. Compose `std.system` and `std.module` via `imports`, resolve conflicts with `std.mkDefault` / `std.mkForce` / `std.mkOverride`, layer `profiles` (including `function(platform)`), override values with `--set FLAG=VALUE`, and validate `std.constraint` rules before evaluation reaches Nix.
- **Typed USE flags & first-class base.** Declare `bool`, `int`, `string`, `enum`, and `listOf` options. Use curated, typed per-package flags on the first-class `std.base.*` package set (`enewald base`, `packageFlags`, `requires`/`implies`, per-OS masks, `baseFlags = "deep"`) or broad nixpkgs switch mapping (`useFlags = true | "deep"`, curated alias groups, enum `switches`, explicit `args`, `platform = "march" | "mtune"`, and `enewald harvest` to inspect nixpkgs switches).
- **Hybrid repositories & native Lua recipes.** Mix pinned `nixpkgs` / `nixpkgs_bin` and native Lua recipes (`enewald`, `enewald_bin`, `enewald_source`) in the same config, or restrict to native recipes with `repositories = { "enewald" }`. Native recipes (`std.package`, `std.freebsdComponent`, `std.freebsdProgram`, `std.seed`, `std.fetchurl`, `std.fetchFromGitHub`, `std.fetchFromGitLab`, `std.fetchFromCodeberg`, `std.fetchpatch`; `meta.license` is an SPDX id or a list of them) support `autotools`, `cmake`, `meson`, `make`, `custom`, and `freebsd` build systems, alongside `:override`, `:overrideAttrs`, `:appendAttrs`, and FHS `priority`.
- **ABI-aware rebuild cutoffs & grafting.** Unmodified nixpkgs packages retain upstream store paths and substitute from upstream caches. For system-wide `replace` entries, enewald fingerprints ELF (including symbol versions and data object sizes) and Mach-O dynamic libraries plus normalized public headers (`enewald abi`, `enewald abi-diff`). Compatible replacements graft dependent binaries by rewriting store references without IFD (`--cutoff abi`; `--cutoff rebuild` forces full rebuilds). The per-derivation executor (`--executor auto | nix | enewald`, `--jobs`, `--trust-abi-tools`) stops cascades at the first layer whose output or ABI is unchanged.
- **Native store, Snix evaluation & Nix-free builds.** Build through CppNix or use enewald's own Nix-compatible store (`ENEWALD_STORE_ROOT`, `ENEWALD_BACKEND=native`, or automatic when `nix-store` is absent) with HTTP/`file://` substitution (xz/zstd NARs, Ed25519 signature verification), multi-user `enewald daemon`, and `enewald gc`. Builds run without Nix inside rootless Linux namespaces, FreeBSD jails (using the Linuxulator for same-CPU Linux derivations), or offline aarch64 Linux QEMU build VMs (`9p`) for native Autotools and FreeBSD recipes. `enewald-eval` (`eval/`) evaluates Nix expressions via Snix directly into the native store.
- **Cross-architecture builds, builder VMs & smoke testing.** Select build `--system` and cross `--target` in config (`platform = { system, cross }`) or CLI. Run `--keep-going`, `--smoke` (executing built binaries on target, via QEMU for cross targets, with `smokeIgnore`), and `--report <path>` JSON status reports. Manage Linux builder VMs (`builder.lua`, `enewald builder`) with SSH remote building and a local Harmonia binary cache, or boot Nix-free self-hosting VMs (`selfhost.lua`).
- **Locking, signed binary caches & reproducibility.** `enewald.lock` (`enewald lock`, `--without-nixpkgs`, `enewald pin-seed`) pins nixpkgs, native recipes, binary seeds, and cache keys. Initialize signing keys locally or on a builder VM (`enewald cache-init --on-builder`), publish closures (`enewald publish` / `build --publish`) with `--check` reproducibility verification (`nix-store --check` or salted-twin rebuilds), spot-check cached paths (`enewald cache-verify`), issue signed revocations (`enewald cache-revoke`), enforce retention (`enewald cache-gc`), and audit binary bootstrap seeds (`enewald seeds`).
- **enewaldOS (FreeBSD + OpenRC).** Build bootable UEFI `iso` and GPT `disk` images that boot FreeBSD's `loader.efi` directly (no GRUB) with a `GENERIC` or custom FreeBSD kernel (`image.kernel`) and OpenRC on a read-only root + `/nix/store` (with optional persistent `/var` and `/root`). Declaratively configure DHCP or static IPv4 networking, SSH, users & `doas` / `switch_users`, timezone, keymap, locale, NTP (`openntpd`), `lighttpd`, OpenRC and `supervise-daemon` services, **FreeBSD jails** (`image.jails` with `inherit`/`none`/`ip4`/`vnet` networking, bridges, `pf` firewall rules, nullfs mounts, `rctl`/`cpuset` limits, `allow.*`, `securelevel`, and startup `depends`), and **Linuxulator** packages (`image.linux` and per-jail `linux`, running Linux nixpkgs binaries under `/linux/bin`).
- **Installer, generations & live switching.** Install interactively with the full-screen TUI (`enewald install`), line-by-line (`--plain`), or unattended (`--answers <json>`, `--save`, `--dry-run`) to generate a readable `config.lua` importing `base` and selected modules. Track image generations with `--profile`, `--rollback`, `--generation`, and `enewald generations`. Switch an installed system over SSH (`enewald switch --host ...`), into a mounted root (`--root`), for next boot only (`--boot`), or directly on enewaldOS (rebuilding from `/etc/enewald/config` shipped via `image.config = std.source(".")`).

## CLI commands

| Command | Purpose |
| --- | --- |
| `eval` | Evaluate Lua config (`--lua-only`) or resolve full Nix derivations (`--json`) |
| `build` | Build or substitute packages/images (`--dry-run`, `-o`, `--cutoff`, `--executor`, `--smoke`, `--report`, `--profile`, `--publish`) |
| `run` | Build a config's bootable `image` and launch it in QEMU |
| `switch` | Build and activate a system generation over SSH (`--host`), locally on enewaldOS, or into `--root` |
| `install` | Interactive TUI, `--plain`, or `--answers` installer that writes a config and installs enewaldOS |
| `lock` / `pin-seed` | Pin `nixpkgs`, native `--recipes` (or `--without-nixpkgs`), and binary seeds in `enewald.lock` |
| `cache-init` / `publish` / `cache-verify` / `cache-revoke` / `cache-gc` | Manage Ed25519 keys, reproducibility-checked publishing, verification, signed revocations, and retention for the private binary cache |
| `abi` / `abi-diff` | Print or compare ELF/Mach-O symbol and header ABI fingerprints |
| `base` / `harvest` | Inspect curated `std.base.*` package flags or scan nixpkgs for feature switches |
| `generations` / `builder` / `seeds` | List image profile generations, check Linux builder VM status, or audit binary bootstrap seeds |
| `daemon` / `gc` | Serve the native store to unprivileged users over a Unix socket and garbage-collect unrooted store paths |

## Quick start

From the repository root, use Nix to build the CLI and evaluate the Hello example. The example applies profiles and package overrides to GNU Hello and includes an unmodified `jq`.

```sh
nix-shell --run 'cargo build --locked --bin enewald'
./target/debug/enewald eval examples/hello/config.lua --lua-only --json
./target/debug/enewald build examples/hello/config.lua --dry-run
```

`--lua-only` prints the resolved flags and package specification. The dry run evaluates the pinned nixpkgs and reports what would be built or fetched. Drop `--dry-run` to build the packages, and add `-o result` to create result links.

### Strict build policy

Set `purity = "strict"` on the entry `std.system`. Declare both `platform.system` and `platform.cross`, using `cross = "native"` when the targets match, and pin the external sources you use in `enewald.lock`. Strict builds use the sibling `enewald-eval`, a private store, and the local Linux namespace executor for ordinary derivations. Set `ENEWALD_STORE_ROOT` to a writable native store for the verified outputs. Strict mode rebuilds ordinary dependencies from the evaluated graph. Hash-pinned sources and bootstrap artifacts can be imported by exact hash.

Add `reproducibility = "required"` to check exact output hashes in a second build, including the requested system or disk image. Results are available in `enewald build --json`. A cache signature alone does not satisfy this setting. The strict executor currently refuses native-only recipe backends, remote builders, store-daemon realisation, and profile image rewriting.

An installed machine can require the policy by creating a root-owned `/var/db/enewald/purity-policy.json` with `{"purity":"strict"}`. Add `"reproducibility":"required"` to require the rebuild check for incoming generations. Strict SSH switches also require `"trustedKeys":["name:base64-public-key"]` on the receiver and `ENEWALD_PURITY_SIGNING_KEY` pointing at the builder’s corresponding secret key file. The receiving system verifies the signed evidence and closure bytes before activation. It needs a version of enewald with the strict receiver already installed.

## Reboot-based system rollback

Use an installed image and `enewald` built with the reboot-based boot handoff.
On Linux, boot the legacy confirmed generation with its matching EFI fallback.
Then run `enewald boot enroll --disk /dev/<disk>` as root. The command checks
the running kernel and userspace, the mounted ESP, and the fallback image. The
fallback stays pinned to the enrollment generation. If the stable EFI entry
is lost, boot the fallback from the firmware boot picker and run
`enewald boot repair-linux --disk /dev/<disk>` to restore it.

On FreeBSD, boot the legacy default and run `enewald boot enroll --target
freebsd`. Reboot, escape to the loader prompt, and run `enewald-trial N`
using the generation printed by enrollment. After a successful boot, run
`enewald boot confirm` to complete enrollment. The loader command
`enewald-rescue` boots the original legacy configuration. FreeBSD trials
require console access and manual selection at each trial boot.

On an enrolled installation, `enewald switch` stages the candidate without
changing the running userspace. Linux normally sets a one-time trial through
`BootNext`. FreeBSD prints the command for its loader prompt. A Linux
mounted-root deployment without firmware access reports `staged`. From the
target installation, run `enewald boot next linux --generation N` to schedule
it. After a successful trial, run `enewald boot confirm` as root. To require
OpenRC services to be running, list their names in
`/var/db/enewald/required-services`, separated by whitespace. Confirmation
fails if any listed service fails its status check or takes longer than 30
seconds to respond.

Use `enewald-rollback` to trial the previous confirmed generation, or pass
`--generation N` to select a retained generation that supports the new
handoff. Run `enewald boot list` to inspect the running, staged, pending,
confirmed, and rescue generations. Resetting before confirmation returns
control to the persistent boot selector. On UEFI systems this respects the
machine's OS order. Home directories, password overrides, application data,
and shared volumes persist across generations.

The simulated EFI suite covers interrupted staging and promotion, missing
closures, concurrent pruning, failed health checks, and recovery after EFI
entry loss. AArch64 QEMU smoke tests with persistent EDK2 variables exercised
Linux recovery after a failed `BootNext` trial and FreeBSD's manual handoff,
persistent selector, and rescue command. A separate FreeBSD `nextboot.conf`
prototype returned to the legacy default after an init failure. Power-loss
verification and testing on physical UEFI hardware remain release gates.

## Boot a native Linux initramfs

The [native initramfs configuration](examples/native-initramfs/config.lua) selects only the `enewald` repository. Its packages come from the pinned recipe collection. Enewald fetches the pinned BusyBox and Linux kernel seeds from signed caches. When Hello is missing, it verifies the source archive and uses the pinned Autotools toolchain in an offline aarch64 Linux VM. It runs the recipe's tests and packages a static `/bin/hello`. The build uses a compiled Enewald CLI and `qemu-system-aarch64` with 9p support for source builds.

```sh
export ENEWALD_STORE_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/enewald/native-store"
./target/debug/enewald build examples/native-initramfs/config.lua -o result-native-initramfs
./result-native-initramfs/bin/run-enewald-vm
```

Run `/bin/hello` at the BusyBox prompt and type `exit` to power off. `enewald run examples/native-initramfs/config.lua` builds and launches it in one step. Use `--publish` to publish Hello and the image as separate cache entries. On another machine that trusts that cache, Enewald substitutes Hello before assembling the image. Source builds and assembly run without Nix or Snix. Use `--recipes ../enewaldpkgs` while editing the working-tree recipes. For a standalone native lock, `enewald lock --without-nixpkgs --recipes ../enewaldpkgs` pins the recipe tree without resolving nixpkgs.

## Boot enewaldOS in QEMU

The demo ISO uses an `aarch64-linux` builder to cross-compile for `aarch64-freebsd`. You'll need access to that builder and `qemu-system-aarch64` with AArch64 UEFI firmware on the machine running the VM.

```sh
./target/debug/enewald run examples/freebsd-iso/config.lua
```

Enable optional features with `--set`, such as `--set jails=true`, `--set vnet_jail=true`, `--set linux=true`, `--set redis=true`, or `--set web=true`.

The [machine configuration](machines/enewaldos/config.lua) and [installer entry point](machines/enewaldos/install.lua) use the seed binary pinned in `enewald.lock` and ship `/etc/enewald/config` so the machine can rebuild and `enewald switch` itself. The demo ISO is a starting point for checkouts without access to the project's seed cache.

## Explore the repository

- [Architecture diagram](architecture.svg) shows how a Lua configuration becomes Nix derivations, packages, and bootable generations.
- [Examples](examples/) cover [profiles & overrides](examples/hello/config.lua), [global USE flags](examples/use-flags/config.lua), [first-class base flags](examples/base-flags/config.lua), [enum & platform flags](examples/non-bool-flags/config.lua), [ABI cutoff & grafting](examples/zlib-cutoff/config.lua) ([OpenSSL cascade](examples/openssl-cutoff/config.lua)), [native recipes](examples/recipes/config.lua), [native Linux initramfs](examples/native-initramfs/config.lua), [native FreeBSD builds](examples/native-freebsd/config.lua), and [FreeBSD ISO/jails/Linuxulator](examples/freebsd-iso/config.lua).
- [Machine & VM configs](machines/enewaldos/config.lua) include the [enewaldOS installer](machines/enewaldos/install.lua), [Linux builder VM](builder.lua), [Nix-free self-hosting VM](selfhost.lua), and [self-build config](enewald.lua).
- [Native package recipes](https://github.com/eikrt/enewaldpkgs/tree/main/by-name) in `enewaldpkgs` cover FreeBSD kernel & base components, OpenRC, OpenSSH, OpenSSL, coreutils, curl, git, vim, and CLI tools.
- [Bootstrap scripts](bootstrap/) exercise self-hosting, seed builds, and reproducibility checks.

## License

- `enewald` (the root crate) is licensed under the MIT License; see [LICENSE](LICENSE).
- `enewald-eval` (`eval/`), a separate subprocess that links Snix (`snix-eval` and `nix-compat`) and ports store builtins from `snix-glue`, is licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`); see [eval/LICENSE](eval/LICENSE).
