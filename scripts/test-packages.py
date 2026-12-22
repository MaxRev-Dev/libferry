#!/usr/bin/env python3
"""Build and test both packages from their unpacked archives, outside the repository."""
import os
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def toml(path):
    return tomllib.loads(path.read_text(encoding='utf-8'))


def cargo(folder, *arguments, **variables):
    print(f'+ {folder.name}: cargo {" ".join(arguments)}', flush=True)
    subprocess.run(['cargo', *arguments], cwd=folder, env=os.environ | variables, check=True)


with tempfile.TemporaryDirectory(prefix='libferry-packages-') as folder:
    work = Path(folder).resolve()
    # The unpacked files are outside the reach of rust-toolchain.toml.
    settings = {
        'CARGO_TARGET_DIR': str(work / 'target'),
        'RUSTUP_TOOLCHAIN': toml(root / 'rust-toolchain.toml')['toolchain']['channel'],
    }
    cargo(root, 'package', '--workspace', '--locked', '--no-verify', **settings)
    version = toml(root / 'Cargo.toml')['workspace']['package']['version']
    for name in ('libferry', 'libferry-cli'):
        with tarfile.open(work / f'target/package/{name}-{version}.crate') as archive:
            archive.extractall(work / 'unpacked', filter='data')
        (work / 'unpacked' / f'{name}-{version}').rename(work / name)
        for required in ('LICENSE-MIT', 'LICENSE-APACHE', 'README.md'):
            if not (work / name / required).is_file():
                raise SystemExit(f'{name} does not contain {required}')

    library, cli = work / 'libferry', work / 'libferry-cli'
    cargo(library, 'test', '--locked', **settings)
    # Build the documentation as docs.rs does, without LIEF's library.
    docs = toml(library / 'Cargo.toml')['package']['metadata']['docs']['rs']['cargo-args']
    cargo(library, 'doc', '--no-deps', '--locked', *docs, RUSTDOCFLAGS='-D warnings', **settings)

    # The package leaves out its tests, because they use the library's test binaries.
    shutil.copytree(root / 'crates/libferry-cli/tests', cli / 'tests')
    # The patch changes Cargo.lock, so --locked is not possible.
    patch = f"patch.crates-io.libferry.path='{library.as_posix()}'"
    cargo(cli, 'test', '--config', patch, **settings)
    for package in toml(cli / 'Cargo.lock')['package']:
        if package['name'] == 'libferry' and 'source' in package:
            raise SystemExit(f'libferry-cli did not use the unpacked library: {package}')
print('Both packages passed.')
