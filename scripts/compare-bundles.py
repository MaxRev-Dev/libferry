#!/usr/bin/env python3
"""Read-only comparison of two native library directories."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path
import re

import lief


def unsuffix(name, suffix):
    # libferry inserts the chosen suffix before the ABI version / extension.
    return re.sub(re.escape(suffix) + r"(?=(?:\.\d+)*\.(?:dll|dylib)$|\.so(?:\.|$))", "", name)


def inventory(root):
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}


def metadata(path):
    if lief.is_elf(str(path)):
        binary = lief.ELF.parse(str(path))
        if binary is None:
            raise ValueError(f"cannot parse ELF: {path}")
        return Counter(("DT_NEEDED", n) for n in binary.libraries) + Counter(
            ("SONAME", e.name)
            for e in binary.dynamic_entries
            if isinstance(e, lief.ELF.DynamicSharedObject)
        )
    if lief.is_pe(str(path)):
        binary = lief.PE.parse(str(path))
        if binary is None:
            raise ValueError(f"cannot parse PE: {path}")
        names = Counter(("PE import", i.name) for i in binary.imports)
        names.update(("PE delay import", i.name) for i in binary.delay_imports)
        if binary.has_exports:
            names[("PE export identity", binary.get_export().name)] += 1
        return names
    if lief.is_macho(str(path)):
        fat = lief.MachO.parse(str(path))
        if fat is None or len(fat) == 0:
            raise ValueError(f"cannot parse Mach-O: {path}")
        # Retain the owner of the slices while iterating their load commands.
        return Counter(
            (f"Mach-O {b.header.cpu_type.name} {c.command.name}", c.name)
            for b in fat
            for c in b.libraries
        )
    return None  # resources are compared by path, not binary metadata


def compare_names(old, new, groups, other, file, suffix):
    # Match only suffix changes (with unchanged import kind and path prefix).
    # All other changes, including case, paths, aliases and extra imports,
    # are reported verbatim rather than treated as equivalent.
    removed, added = old - new, new - old
    for (kind, name), count in sorted(added.items()):
        original = (kind, unsuffix(name, suffix))
        if original[1] != name and removed[original]:
            matched = min(count, removed[original])
            groups[kind] += matched
            removed[original] -= matched
            added[(kind, name)] -= matched
    for direction, names in [("removed", removed), ("added", added)]:
        for (kind, name), count in sorted(names.items()):
            if count:
                other[(direction, kind, name)].append(f"{file} ({count})" if count > 1 else file)


def compare(output, package, suffix):
    actual, reference = inventory(output), inventory(package)
    pairs = {name: name for name in sorted(actual.keys() & reference.keys())}
    for name in sorted(actual.keys() - pairs.values()):
        original = unsuffix(name, suffix)
        if original in reference and original not in pairs:
            pairs[original] = name
    renamed = [name for name, dest in pairs.items() if name != dest]
    print(f"Files: package={len(reference)}, output={len(actual)}, "
          f"matched={len(pairs)}, {suffix} renames={len(renamed)}")
    if renamed:
        print(f"Renamed package files: {', '.join(sorted(renamed))}")
    package_only = reference.keys() - pairs.keys()
    output_only = actual.keys() - pairs.values()
    for label, paths in [("Package only", package_only), ("Output only", output_only)]:
        print(f"{label} ({len(paths)}): {', '.join(sorted(paths)) or '-'}")

    groups, other = Counter(), defaultdict(list)
    native = 0
    for old, new in pairs.items():
        before, after = metadata(reference[old]), metadata(actual[new])
        if before is None and after is None:
            continue
        if before is None or after is None:
            raise ValueError(f"native/resource mismatch: {old} -> {new}")
        native += 1
        compare_names(before, after, groups, other, old, suffix)
    print(f"Matched metadata: {native} native files, {len(pairs) - native} resources")
    print("Dependency/identity suffix replacements (by kind):")
    for kind, count in sorted(groups.items()):
        print(f"  {kind}: {count}")
    if not groups:
        print("  none")
    print("Other dependency/identity differences (grouped by name):")
    for (direction, kind, name), files in sorted(other.items()):
        print(f"  {direction} {kind} {name}: {', '.join(files)}")
    if not other:
        print("  none")
    return bool(package_only or output_only or other)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="libferry output native directory")
    parser.add_argument("package", type=Path, help="reference package native directory")
    parser.add_argument("--suffix", default="-vendor", help="expected rename suffix (default: -vendor)")
    parser.add_argument("--allow-differences", action="store_true", help="report differences without failing")
    args = parser.parse_args()
    try:
        differences = compare(args.output, args.package, args.suffix)
        return int(differences and not args.allow_differences)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"comparison failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
