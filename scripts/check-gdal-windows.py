#!/usr/bin/env python3
"""Load trusted GDAL on Windows and isolate failing DLLs in fresh processes."""

import argparse
import contextlib
import ctypes
import os
from pathlib import Path
import subprocess
import sys


WINMODE = 0x1100  # LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS


def load(path: Path, redist_root: Path | None, probe_only: bool) -> bytes | None:
    # The LOAD_DIR mode requires a fully qualified, native Windows path.
    # The baseline cache lacks vcomp140.dll, so only the baseline may
    # consult the explicit, trusted extra VC redist directory.
    dll = str(path.resolve(strict=True))
    redist = (
        os.add_dll_directory(str(redist_root.resolve(strict=True)))
        if redist_root is not None
        else contextlib.nullcontext()
    )
    with redist:
        gdal = ctypes.WinDLL(dll, winmode=WINMODE)
        if probe_only:
            return None
        gdal.GDALVersionInfo.argtypes = [ctypes.c_char_p]
        gdal.GDALVersionInfo.restype = ctypes.c_char_p
        version = gdal.GDALVersionInfo(b"RELEASE_NAME")
        if version != b"3.13.3":
            raise RuntimeError(f"unexpected GDAL version {version!r}")
        return version


def diagnose(directory: Path, redist_root: Path | None) -> None:
    failures = 0
    script = str(Path(__file__).resolve())
    for dll in sorted(directory.glob("*.dll")):
        # One process per DLL: a previously loaded module must not mask
        # a missing or stale dependency in a later probe.
        command = [sys.executable, script, str(dll), "--probe-only"]
        if redist_root is not None:
            command += ["--redist-root", str(redist_root)]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            failures += 1
            details = (result.stdout + result.stderr).strip()
            print(f"  {dll.name}: exit {result.returncode}; {details}", flush=True)
    print(f"Individual DLL probes: {failures} failed", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--label", default="GDAL")
    parser.add_argument("--redist-root", type=Path)
    parser.add_argument("--probe-only", action="store_true")
    args = parser.parse_args()
    try:
        version = load(args.dll, args.redist_root, args.probe_only)
        if version is not None:
            print(f"{args.label}: loaded GDAL {version.decode()} from {args.dll.resolve()}")
    except (OSError, AttributeError, RuntimeError) as error:
        print(
            f"{args.label}: {args.dll.resolve()} failed: "
            f"WinError={getattr(error, 'winerror', None)}; {error}",
            flush=True,
        )
        if not args.probe_only:
            diagnose(args.dll.parent, args.redist_root)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
