#!/usr/bin/env python3
"""Fetch and verify ax's pinned sealed Portal transfer release; never publish it.

Shared verification: the public `prepare-native.py` and the private release
check both call it. They differ only in the source the locked
`portal-transfer-sdk` package must come from (`adapter_source`).

The release is the public, sealed `portal-transfer/<version>/` directory on
downloads.getaster.now: one `libportal_transfer_ffi-<rid>.tar.gz` per target,
`SHA256SUMS` over the archives and `RECEIPT.json`. `release/native-input.json`
pins the version and the receipt digest, and names the Aster source and Aster
SDK publication receipt the release must be built from. The C ABI comes from
`Cargo.lock` (`aster-sys`).

The release must also be the one the locked `portal-transfer-sdk` package was
published for: its `native-identity.json`, read from the package Cargo fetched
with the `Cargo.lock` checksum, must name the same SDK version, Aster SDK
version, Aster SDK receipt, Aster source, ABI and, for the target, the same
static archive and `link.json` digests. The package's build script verifies
the unpacked archive against the same pins; this is the release-side check.

A prepared release directory holds `RECEIPT.json`, `SHA256SUMS`, the target's
archive and the unpacked `libportal_transfer_ffi-<rid>/`, which is what
`PORTAL_TRANSFER_SEALED_DIR` names. Reuse re-verifies the retained archive and
compares the unpacked tree with it byte for byte, so no local file is trusted
on its own.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
import tomllib
import urllib.request
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = 'ax-native-input'
BASE_URL = 'https://downloads.getaster.now/portal-transfer'
RIDS = {'aarch64-apple-darwin': 'osx-arm64', 'x86_64-unknown-linux-gnu': 'linux-x64',
        'aarch64-unknown-linux-gnu': 'linux-arm64', 'x86_64-pc-windows-msvc': 'win-x64'}
SDK_PACKAGE = 'portal-transfer-sdk'
CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index'
# How an error names the source the adapter must come from; a caller that
# accepts another source registers its name here.
SOURCE_NAMES = {CRATES_IO: 'crates.io'}
HEADERS = ('aster_ffi.h', 'portal_transfer.h')
# Anything that loads as a shared library is refused, wherever it sits.
SHARED = re.compile(r'\.(dylib|so|dll)(\.|$)', re.IGNORECASE)
MAX_DOWNLOAD = 1024**3
MAX_METADATA = 1024**2
MAX_EXTRACTED = 2 * 1024**3
HEX64 = re.compile('[a-f0-9]{64}')
HEX40 = re.compile('[a-f0-9]{40}')
VERSION = re.compile(r'\d+\.\d+\.\d+')
# The build.json `native_input` record; `artifacts.py inventory` requires it.
IDENTITY = {'version': VERSION, 'receipt_sha256': HEX64, 'archive_sha256': HEX64,
            'static_sha256': HEX64, 'link_sha256': HEX64, 'aster_source': HEX40}


def static_library(target):
    return 'portal_transfer_ffi.lib' if target.endswith('-windows-msvc') else 'libportal_transfer_ffi.a'


def archive_name(target):
    return f'libportal_transfer_ffi-{RIDS[target]}.tar.gz'


class HttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise ValueError('Release redirects require HTTPS')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_name(value):
    if not isinstance(value, str) or value != Path(value).name or value in {'', '.', '..'}:
        raise ValueError('Unsafe release filename')
    return value


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read_url(url, destination, maximum):
    if not url.startswith('https://'):
        raise ValueError('Release downloads require HTTPS')
    opener = urllib.request.build_opener(HttpsRedirectHandler())
    # The download host refuses urllib's default "Python-urllib/3.x" agent with
    # 403 on some paths, including the portal-transfer releases.
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    with opener.open(request, timeout=60) as source, destination.open('xb') as output:
        count = 0
        while block := source.read(1024 * 1024):
            count += len(block)
            if count > maximum:
                raise ValueError('Download exceeds its size limit')
            output.write(block)


def load_pin(root):
    path = root / 'release/native-input.json'
    if not path.is_file():
        raise ValueError('release/native-input.json must pin a sealed Portal transfer release')
    pin = json.loads(path.read_text())
    if pin.get('schema') != 2:
        raise ValueError('release/native-input.json has an unsupported schema')
    if pin.get('version') is None or pin.get('receipt_sha256') is None:
        raise ValueError('release/native-input.json does not pin a sealed Portal transfer release yet')
    for key, pattern in (('version', VERSION), ('receipt_sha256', HEX64),
                         ('aster_source', HEX40), ('aster_sdk_receipt_sha256', HEX64)):
        if not isinstance(pin.get(key), str) or not pattern.fullmatch(pin[key]):
            raise ValueError('invalid native input pin field: ' + key)
    return pin


def locked_packages(root):
    return tomllib.loads((root / 'Cargo.lock').read_text()).get('package', [])


def locked_aster(root):
    """The Aster C ABI (major, minor) that Cargo.lock pins through aster-sys."""
    found = [p for p in locked_packages(root) if p.get('name') == 'aster-sys' and p.get('source') == CRATES_IO]
    if len(found) != 1:
        raise ValueError('Cargo.lock must pin exactly one aster-sys from crates.io')
    # aster-sys is versioned <ABI major>.<ABI minor>.<Aster release>.
    major, minor, _ = (int(part) for part in found[0]['version'].split('.'))
    return major, minor


def cargo_home():
    return Path(os.environ.get('CARGO_HOME') or Path.home() / '.cargo')


def adapter_identity(root, adapter_source=CRATES_IO):
    """The locked portal-transfer-sdk version and its packaged native-identity.json.

    The package is read from Cargo's download cache, and only a file whose
    digest is the Cargo.lock checksum counts: `cargo fetch --locked` puts it there.
    """
    found = [p for p in locked_packages(root) if p.get('name') == SDK_PACKAGE]
    if (len(found) != 1 or found[0].get('source') != adapter_source
            or not isinstance(found[0].get('checksum'), str) or not HEX64.fullmatch(found[0]['checksum'])):
        raise ValueError('Cargo.lock must pin exactly one portal-transfer-sdk from ' + SOURCE_NAMES.get(adapter_source, adapter_source))
    version, checksum = found[0]['version'], found[0]['checksum']
    stem = f'{SDK_PACKAGE}-{version}'
    for crate in sorted((cargo_home() / 'registry' / 'cache').glob(f'*/{stem}.crate')):
        if crate.is_symlink() or not crate.is_file() or digest(crate) != checksum:
            continue
        with tarfile.open(crate, 'r:gz') as package:
            try:
                member = package.getmember(f'{stem}/native-identity.json')
            except KeyError:
                raise ValueError(f'the locked {stem} package carries no native-identity.json') from None
            if not member.isfile() or member.size > MAX_METADATA:
                raise ValueError(f'the locked {stem} package has an invalid native-identity.json')
            with package.extractfile(member) as data:
                return version, json.loads(data.read())
    raise ValueError(f'the locked {stem} package is not in the Cargo cache with its Cargo.lock checksum '
                     '(run cargo fetch --locked)')


def check_adapter(receipt, entry, pin, target, root, adapter_source=CRATES_IO):
    """The release is the one the locked adapter package pins, for this target."""
    version, identity = adapter_identity(root, adapter_source)
    if identity.get('format_version') != 1 or identity.get('kind') != 'portal-transfer-sdk-identity':
        raise ValueError('unsupported portal-transfer-sdk native-identity.json')
    if identity.get('sdk_version') != version:
        raise ValueError('portal-transfer-sdk identity names another package version')
    for key, expected in (('aster_sdk_version', receipt.get('aster_sdk_version')),
                          ('aster_sdk_receipt_sha256', pin['aster_sdk_receipt_sha256']),
                          ('aster_source', pin['aster_source']), ('aster_abi', receipt.get('abi'))):
        if identity.get(key) != expected:
            raise ValueError('release differs from the locked portal-transfer-sdk identity: ' + key)
    pinned = identity.get('targets', {}).get(target)
    if not isinstance(pinned, dict):
        raise ValueError('the locked portal-transfer-sdk pins no archive for target ' + target)
    for key, expected in (('rid', RIDS[target]), ('static_library', 'lib/' + static_library(target)),
                          ('static_sha256', entry['static_sha256']), ('link_sha256', entry['link_sha256'])):
        if pinned.get(key) != expected:
            raise ValueError(f'release differs from the locked portal-transfer-sdk identity for {target}: {key}')


def abi_text(abi):
    return f'{abi >> 16}.{(abi >> 8) & 0xff}.{abi & 0xff}'


def check_receipt(receipt, pin, target, root, adapter_source=CRATES_IO):
    if (receipt.get('format_version') != 1 or receipt.get('kind') != 'portal-transfer-public-release'
            or receipt.get('product') != 'portal-transfer'):
        raise ValueError('not a Portal transfer public release receipt')
    if receipt.get('version') != pin['version']:
        raise ValueError('release receipt names another version')
    if receipt.get('license') != 'Apache-2.0':
        raise ValueError('release receipt licence is not Apache-2.0')
    if receipt.get('rehearsal') is not False:
        raise ValueError('release receipt is a rehearsal')
    if receipt.get('aster_source') != pin['aster_source']:
        raise ValueError('release Aster source differs from ax\'s Aster pin')
    if receipt.get('aster_sdk_receipt_sha256') != pin['aster_sdk_receipt_sha256']:
        raise ValueError('release Aster SDK receipt differs from ax\'s Aster pin')
    # aster_sdk_version is the version of the private `aster` facade crate in
    # the Aster SDK publication receipt (0.3.2524 in receipt 249 for aster-rpc
    # 0.3.2525; 0.3.2571 in receipt 282), not aster-rpc's: the adapter identity
    # below binds it.
    major, minor = locked_aster(root)
    abi = receipt.get('abi')
    if type(abi) is not int or abi >> 8 != (major << 8) | minor:
        raise ValueError(f'release Aster ABI differs from Cargo.lock ({major}.{minor})')
    entry = receipt.get('archives', {}).get(archive_name(target))
    if not isinstance(entry, dict) or entry.get('target') != target or entry.get('rid') != RIDS[target]:
        raise ValueError('release has no archive for target ' + target)
    if any(not isinstance(entry.get(key), str) or not HEX64.fullmatch(entry[key])
           for key in ('sha256', 'static_sha256', 'link_sha256')):
        raise ValueError('release receipt archive digests are malformed')
    check_adapter(receipt, entry, pin, target, root, adapter_source)
    return entry


def read_sums(path):
    entries = {}
    for line in path.read_text().splitlines():
        checksum, separator, name = line.partition('  ')
        if not separator or not HEX64.fullmatch(checksum) or not name or name in entries:
            raise ValueError('malformed SHA256SUMS in ' + path.parent.name)
        entries[name] = checksum
    return entries


def unpack(archive, output):
    seen, total = set(), 0
    with tarfile.open(archive, 'r:gz') as source:
        for member in source:
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or '\\' in member.name or ':' in member.name or member.name in seen:
                raise ValueError('unsafe or duplicate native archive path')
            seen.add(member.name)
            destination = output.joinpath(*path.parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise ValueError('native archive links and special files are forbidden')
            total += member.size
            if total > MAX_EXTRACTED:
                raise ValueError('native archive exceeds extraction limit')
            destination.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as data, destination.open('xb') as dest:
                shutil.copyfileobj(data, dest)


def tree_files(tree):
    files = {}
    for path in sorted(tree.rglob('*')):
        relative = path.relative_to(tree).as_posix()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('sealed archive contains a link or special file: ' + relative)
        if path.is_file():
            files[relative] = path
    return files


def matches_archive(tree, archive):
    """The unpacked tree holds exactly the archive's files, byte for byte."""
    expected = {}
    with tarfile.open(archive, 'r:gz') as source:
        for member in source:
            if member.isfile():
                with source.extractfile(member) as data:
                    expected[member.name] = data.read()
    prefix = tree.name + '/'
    expected = {name.removeprefix(prefix): data for name, data in expected.items() if name.startswith(prefix)}
    actual = tree_files(tree)
    if set(actual) != set(expected) or any(actual[name].read_bytes() != data for name, data in expected.items()):
        raise ValueError('unpacked sealed archive differs from the verified archive')


def verify_tree(tree, target, receipt, entry):
    files = tree_files(tree)
    shared = sorted(name for name in files if SHARED.search(PurePosixPath(name).name))
    if shared:
        raise ValueError('sealed archive contains a shared library: ' + ', '.join(shared))
    library = 'lib/' + static_library(target)
    expected = {library, *('include/' + name for name in HEADERS), 'link.json', 'LICENSE',
                'THIRD-PARTY-NOTICES.txt', 'SHA256SUMS'}
    if set(files) != expected:
        raise ValueError('sealed archive file set differs for ' + target)
    sums = read_sums(files['SHA256SUMS'])
    if set(sums) != expected - {'SHA256SUMS'} or any(digest(files[n]) != d for n, d in sums.items()):
        raise ValueError('sealed archive SHA256SUMS does not match its files')
    if digest(files[library]) != entry['static_sha256']:
        raise ValueError('static library differs from the release receipt static_sha256')
    if digest(files['link.json']) != entry['link_sha256']:
        raise ValueError('link.json differs from the release receipt link_sha256')
    link = json.loads(files['link.json'].read_text())
    if link.get('target') != target or link.get('rid') != RIDS[target] or link.get('static_library') != library:
        raise ValueError('link.json is for another target')
    if link.get('static_sha256') != entry['static_sha256']:
        raise ValueError('link.json names another static library')
    for key, value in (('aster_abi', receipt['abi']), ('aster_source', receipt['aster_source']),
                       ('aster_sdk_version', receipt['aster_sdk_version']),
                       ('aster_sdk_receipt_sha256', receipt['aster_sdk_receipt_sha256'])):
        if link.get(key) != value:
            raise ValueError('link.json differs from the release receipt: ' + key)
    if any(digest(files['include/' + name]) != link.get('headers_sha256', {}).get(name) for name in HEADERS):
        raise ValueError('sealed headers differ from link.json')


def check_downloads(release, target, pin, root, adapter_source=CRATES_IO):
    """The receipt, its entry for target and the two file digests, before anything is unpacked."""
    receipt_path, sums_path = release / 'RECEIPT.json', release / 'SHA256SUMS'
    archive = release / archive_name(target)
    for path in (receipt_path, sums_path, archive):
        if path.is_symlink() or not path.is_file():
            raise ValueError('sealed release is missing ' + path.name)
    receipt_sha256 = digest(receipt_path)
    if receipt_sha256 != pin['receipt_sha256']:
        raise ValueError('release receipt differs from the committed pin')
    receipt = json.loads(receipt_path.read_text())
    entry = check_receipt(receipt, pin, target, root, adapter_source)
    archive_sha256 = digest(archive)
    if read_sums(sums_path).get(archive.name) != archive_sha256:
        raise ValueError('archive differs from the release SHA256SUMS')
    if entry['sha256'] != archive_sha256:
        raise ValueError('archive differs from the release receipt')
    return receipt, entry, receipt_sha256, archive_sha256


def verify_release(release, target, root, adapter_source=CRATES_IO):
    """Verify a prepared release directory and return what the build records."""
    receipt, entry, receipt_sha256, archive_sha256 = check_downloads(release, target, load_pin(root), root, adapter_source)
    archive = release / archive_name(target)
    tree = release / archive.name.removesuffix('.tar.gz')
    if tree.is_symlink() or not tree.is_dir():
        raise ValueError('prepared sealed release is not unpacked')
    matches_archive(tree, archive)
    verify_tree(tree, target, receipt, entry)
    identity = {'version': receipt['version'], 'receipt_sha256': receipt_sha256, 'archive_sha256': archive_sha256,
                'static_sha256': entry['static_sha256'], 'link_sha256': entry['link_sha256'],
                'aster_source': receipt['aster_source']}
    return {'directory': tree, 'identity': identity, 'receipt': receipt}


def prepare(target, output, root=ROOT, download=None, adapter_source=CRATES_IO):
    pin = load_pin(root)
    if download is None:
        prefix = BASE_URL + '/' + quote(pin['version']) + '/'
        download = lambda name, destination: read_url(
            prefix + quote(safe_name(name)), destination,
            MAX_METADATA if name in ('RECEIPT.json', 'SHA256SUMS') else MAX_DOWNLOAD)
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix='native-input-') as temp:
        work = Path(temp) / 'release'
        work.mkdir()
        # Refuse a wrong receipt before fetching the archive, and a wrong archive before unpacking it.
        download('RECEIPT.json', work / 'RECEIPT.json')
        if digest(work / 'RECEIPT.json') != pin['receipt_sha256']:
            raise ValueError('release receipt differs from the committed pin')
        check_receipt(json.loads((work / 'RECEIPT.json').read_text()), pin, target, root, adapter_source)
        for name in ('SHA256SUMS', archive_name(target)):
            download(name, work / name)
        check_downloads(work, target, pin, root, adapter_source)
        unpacked = Path(temp) / 'unpacked'
        unpacked.mkdir()
        unpack(work / archive_name(target), unpacked)
        roots = list(unpacked.iterdir())
        expected = archive_name(target).removesuffix('.tar.gz')
        if [p.name for p in roots] != [expected] or not roots[0].is_dir():
            raise ValueError('sealed archive root must be ' + expected)
        roots[0].rename(work / expected)
        result = verify_release(work, target, root, adapter_source)
        if output.exists():
            shutil.rmtree(output)
        work.rename(output)
    result['directory'] = output / result['directory'].name
    return result


def sealed_input(target, root=ROOT, adapter_source=CRATES_IO):
    """The verified sealed release for target: a set PORTAL_TRANSFER_SEALED_DIR, or a fresh one."""
    directory = os.environ.get('PORTAL_TRANSFER_SEALED_DIR')
    if not directory:
        return prepare(target, root / '.artifacts/native-input' / target, root=root, adapter_source=adapter_source)
    directory = Path(directory).resolve()
    if directory.name != archive_name(target).removesuffix('.tar.gz'):
        raise ValueError('PORTAL_TRANSFER_SEALED_DIR names another target')
    return verify_release(directory.parent, target, root, adapter_source)
