#!/usr/bin/env python3
"""Download and verify the LIEF 1.0.0 archive for a release runner."""
import hashlib
import os
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

archives = {
    'linux-x64': ('x86_64-unknown-linux-gnu', 'fefb7b28778850d1047ac43671d6503f0eb86f14db4ed23f9282b87c9c7e1f11'),
    'linux-arm64': ('aarch64-unknown-linux-gnu', '29ae690374ccc7eed64e7780d72b606ab1f6eeac6195d673ae33c53732455e4a'),
    'osx-x64': ('x86_64-apple-darwin', '752900165a6478f4eb06191dd8e8129840bd42fdca29eb6babaee68ca3d2e3b3'),
    'osx-arm64': ('aarch64-apple-darwin', '8b4539a3f3ca98f64d10cf983b70136f545dfaf0f9b5425bf678216d312f8d1a'),
    'win-x64': ('MD-x86_64-pc-windows-msvc', '8fe3cc36cdea253b3430b06c3ab6d9da4e29eff39fbcf3cb8455ee7019e538b0'),
    'win-arm64': ('MD-aarch64-pc-windows-msvc', 'ff387fcc959077d90f57baaf9b446198205d97209fcac6b9aa3d68d2e5829d2f'),
}
target, expected = archives[os.environ['RID']]
name = f'LIEF-rs-{target}.zip'
root = Path(os.environ['RUNNER_TEMP']) / 'lief-precompiled'
root.mkdir(parents=True, exist_ok=True)
archive = root / name
with urlopen(f'https://github.com/lief-project/LIEF/releases/download/1.0.0/{name}') as response:
    archive.write_bytes(response.read())
actual = hashlib.sha256(archive.read_bytes()).hexdigest()
if actual != expected:
    raise RuntimeError(f'SHA-256 mismatch for {name}: {actual}')
with ZipFile(archive) as z:
    z.extractall(root)
with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as env:
    env.write(f'LIEF_RUST_PRECOMPILED={root}\n')
print(f'Verified {name}: {actual}')
