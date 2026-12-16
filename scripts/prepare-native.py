#!/usr/bin/env python3
"""Download and verify the sealed Portal transfer natives that ax links.

Run `cargo fetch --locked` first: the check reads the locked
`portal-transfer-sdk` package from Cargo's cache and requires the downloaded
release to be the one that package pins. Then:

    python3 scripts/prepare-native.py --target aarch64-apple-darwin

It fetches `RECEIPT.json`, `SHA256SUMS` and the target's archive from
downloads.getaster.now, checks them against `release/native-input.json`, the
receipt, `Cargo.lock` and the adapter package, unpacks the archive, verifies
every file in it and prints `PORTAL_TRANSFER_SEALED_DIR=<directory>`. Export
that variable for the Cargo build. The natives are binaries only.
"""
import argparse
from pathlib import Path

import portal_native

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--target', required=True, choices=portal_native.RIDS)
    parser.add_argument('--output', type=Path, help='directory for the prepared release')
    args = parser.parse_args()
    try:
        result = portal_native.prepare(args.target, args.output or ROOT / '.artifacts/native-input' / args.target,
                                       root=ROOT)
    except (ValueError, OSError) as error:
        raise SystemExit(f'prepare-native: {error}')
    print(f'PORTAL_TRANSFER_SEALED_DIR={result["directory"]}')


if __name__ == '__main__':
    main()
