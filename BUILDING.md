# Building ax from source

This repository holds the ax CLI, the Aster Exec crates and the agent
integration, under Apache-2.0. It does not hold the Aster runtime or the Portal
transfer engine. ax links them as binaries: `aster-rpc`, `aster-sys` and
`portal-transfer-sdk` come from crates.io, and the sealed native libraries are
downloaded from `downloads.getaster.now` and checked against pinned digests.
Those components keep their own licence terms; see [NOTICE.md](NOTICE.md). The
build needs no account, token or private registry.

## What you need

- [rustup](https://rustup.rs). The repository's `rust-toolchain.toml` pins Rust
  1.100.0 with `clippy` and `rustfmt`, and rustup installs it on first use. The
  declared minimum is 1.96, but CI builds and tests 1.100.0.
- Python 3.11 or later, for the native preparation step.
- A C toolchain for your platform: Xcode command line tools on macOS, a C
  compiler and linker on Linux, Visual Studio Build Tools (MSVC) on Windows.

Supported targets are `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`.

## Build

```sh
git clone https://github.com/GetAster/ax.git
cd ax
cargo fetch --locked
python3 scripts/prepare-native.py --target aarch64-apple-darwin
```

Use your own target triple from the list above. The last command downloads the
sealed Portal transfer release that `release/native-input.json` pins and
verifies it before it prints one line:

```text
PORTAL_TRANSFER_SEALED_DIR=/path/to/ax/.artifacts/native-input/aarch64-apple-darwin/libportal_transfer_ffi-osx-arm64
```

The check refuses the download unless all of these hold:

- the receipt's SHA-256 is the pinned one;
- the archive matches both `SHA256SUMS` and the receipt, and is for your target;
- the receipt's Aster source, Aster SDK receipt and C ABI match the pin and
  `Cargo.lock`;
- the locked `portal-transfer-sdk` package, which `cargo fetch --locked` put in
  the Cargo cache, names the same native release, and the same static library
  and `link.json` digests for your target;
- the unpacked archive holds exactly the expected files, no shared libraries,
  and digests that match its `SHA256SUMS`, `link.json` and headers.

Export the printed directory, then build:

```sh
export PORTAL_TRANSFER_SEALED_DIR=/path/to/ax/.artifacts/native-input/aarch64-apple-darwin/libportal_transfer_ffi-osx-arm64
cargo build --locked
target/debug/ax --version
```

On Windows, set the variable with `$env:PORTAL_TRANSFER_SEALED_DIR = '...'`.
The Aster library itself is inside the Portal composite, so `aster-sys`
downloads nothing in this build. Build with the default features: a build with
`--no-default-features` leaves out workspace transfer and makes `aster-sys`
download a separate Aster library, which `downloads.getaster.now` serves only
for the newest releases.

## Check

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

## Report a problem

Report build and test failures in the
[ax issue tracker](https://github.com/GetAster/ax/issues), with the output of
`ax --version` (or the commit you built), your operating system and CPU, the
command you ran and what it printed. Remove host names, addresses, keys and
tokens first. [Report a problem](docs/support.md) lists what else helps and how
to report a security problem privately.
