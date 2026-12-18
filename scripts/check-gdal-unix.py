#!/usr/bin/env python3
"""Plan, apply, check, and load both variants of the native GDAL fixture."""
import ctypes
import os
from pathlib import Path
import subprocess
import sys

rid = os.environ['LIBFERRY_TEST_RID']
package = {'linux-x64': 'linuxruntime.minimal.x64', 'linux-arm64': 'linuxruntime.minimal.arm64',
           'osx-x64': 'macosruntime.minimal.x64', 'osx-arm64': 'macosruntime.minimal.arm64'}[rid]
native = Path.home() / '.nuget/packages' / ('maxrev.gdal.' + package) / os.environ['GDAL_VERSION'] / 'runtimes' / rid / 'native'
entry = 'libgdal.so.39' if rid.startswith('linux') else 'libgdal.39.dylib'
cli = Path.cwd() / 'target/debug/libferry'
root = Path(os.environ['RUNNER_TEMP']).resolve()

if len(sys.argv) > 1:
    bundle = Path(sys.argv[1]).resolve()
    def loaded_paths():
        if rid.startswith('linux'):
            return {Path(line.split()[-1]).resolve() for line in Path('/proc/self/maps').read_text().splitlines() if '/' in line}
        dyld = ctypes.CDLL(None)
        dyld._dyld_image_count.restype = ctypes.c_uint32
        dyld._dyld_get_image_name.argtypes = [ctypes.c_uint32]
        dyld._dyld_get_image_name.restype = ctypes.c_char_p
        return {Path(os.fsdecode(dyld._dyld_get_image_name(i))).resolve() for i in range(dyld._dyld_image_count())}
    baseline = loaded_paths()
    lib = ctypes.CDLL(str(bundle / entry), mode=os.RTLD_NOW)
    lib.GDALVersionInfo.argtypes = [ctypes.c_char_p]
    lib.GDALVersionInfo.restype = ctypes.c_char_p
    version = lib.GDALVersionInfo(b'RELEASE_NAME')
    if not version:
        raise RuntimeError('GDALVersionInfo returned no version')
    loaded = loaded_paths() - baseline
    bundled = {p for p in loaded if p.parent == bundle}
    if bundle / entry not in bundled or len(bundled) < 2:
        raise RuntimeError(f'GDAL or its dependencies were not loaded from {bundle}: {bundled}')
    source_names = {p.name for p in native.iterdir() if p.is_file()}
    misplaced = [p for p in loaded if p.name in source_names and p.parent != bundle]
    if misplaced:
        raise RuntimeError(f'GDAL fixture dependencies loaded outside bundle: {misplaced}')
    print(f'Loaded GDAL {version.decode()} and {len(bundled) - 1} bundle dependencies from {bundle}', flush=True)
    sys.exit(0)

for rename in ('none', 'suffix'):
    bundle = root / f'gdal-bundle-{rename}'
    plan = root / f'gdal-plan-{rename}.json'
    args = [str(cli), 'plan', '--target', rid, '--seed', str(native / entry), '--search-root', str(native),
            '--output', str(bundle), '--plan-file', str(plan), '--rename', rename]
    if rename == 'suffix':
        args.append('--suffix=-test')
    for command in (args, [str(cli), 'apply', '--plan-file', str(plan)],
                    [str(cli), 'check', '--target', rid, '--output', str(bundle)],
                    [sys.executable, str(Path(__file__).resolve()), str(bundle)]):
        subprocess.run(command, check=True, cwd=root)
