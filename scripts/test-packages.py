#!/usr/bin/env python3
"""Build and test both packages from their unpacked archives, outside the repository."""
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def toml(path):
    return tomllib.loads(path.read_text(encoding='utf-8'))


def cargo(folder, *arguments, check=True, env=os.environ, **variables):
    print(f'+ {folder.name}: cargo {" ".join(arguments)}', flush=True)
    return subprocess.run(['cargo', *arguments], cwd=folder, env=env | variables, check=check)


def cargo_test(folder, *arguments, **variables):
    print(f'+ {folder.name}: cargo test {" ".join(arguments)}', flush=True)
    passed = 0
    with subprocess.Popen(['cargo', 'test', *arguments], cwd=folder, env=os.environ | variables,
                          stdout=subprocess.PIPE, encoding='utf-8') as process:
        for line in process.stdout:
            print(line, end='', flush=True)
            if match := re.match(r'test result: ok\. (\d+) passed', line):
                passed += int(match[1])
    if process.returncode:
        raise SystemExit(f'{folder.name}: tests failed')
    if not passed:
        raise SystemExit(f'{folder.name}: no tests ran')
    print(f'{folder.name}: {passed} tests passed', flush=True)


def build_docs(folder, **settings):
    """Build the documentation as docs.rs does, where LIEF cannot be downloaded."""
    arguments = toml(folder / 'Cargo.toml')['package']['metadata']['docs']['rs']['cargo-args']
    cargo(folder, 'fetch', '--locked', **settings)
    # Port 9 refuses connections. Cargo itself needs no network after the fetch.
    proxy = 'http://127.0.0.1:9'
    settings |= {name: proxy for name in ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy')}
    settings |= {'NO_PROXY': '', 'no_proxy': '', 'RUSTDOCFLAGS': '-D warnings'}
    # A LIEF folder set by the caller would hide a missing docs.rs setting.
    env = {name: value for name, value in os.environ.items() if name != 'LIEF_RUST_PRECOMPILED'}
    # A clean folder, because the tests have already downloaded LIEF to the other one.
    settings['CARGO_TARGET_DIR'] = str(folder.parent / 'docs-target')
    command = ('doc', '--no-deps', '--locked', '--offline')
    print('The next build must fail, or the one after it proves nothing.', flush=True)
    if cargo(folder, *command, check=False, env=env, **settings).returncode == 0:
        raise SystemExit('the documentation builds without the docs.rs arguments')
    cargo(folder, *command, *arguments, env=env, **settings)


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
    cargo_test(library, '--locked', **settings)
    build_docs(library, **settings)

    # The package leaves out its tests, because they use the library's test binaries.
    shutil.copytree(root / 'crates/libferry-cli/tests', cli / 'tests')
    # Cargo turns off the search for tests in the manifest of a package.
    manifest = cli / 'Cargo.toml'
    text = manifest.read_text(encoding='utf-8')
    manifest.write_text(text.replace('autotests = false', 'autotests = true'), encoding='utf-8')
    # The patch changes Cargo.lock, so --locked is not possible.
    patch = f"patch.crates-io.libferry.path='{library.as_posix()}'"
    cargo_test(cli, '--config', patch, **settings)
    for package in toml(cli / 'Cargo.lock')['package']:
        if package['name'] == 'libferry' and 'source' in package:
            raise SystemExit(f'libferry-cli did not use the unpacked library: {package}')
print('Both packages passed.')
