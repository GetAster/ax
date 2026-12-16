#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"
cargo build --locked -p ax
install -d "$HOME/.local/bin" "$HOME/.local/libexec"
install -m 755 "${CARGO_TARGET_DIR:-target}/debug/ax" "$HOME/.local/libexec/ax-dev"
install -m 755 scripts/ax-dev "$HOME/.local/bin/ax"
