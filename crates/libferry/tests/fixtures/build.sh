#!/usr/bin/env bash
# Regenerate the tiny trusted fixture binaries (Zig 0.15.2 and macOS lipo).
set -euo pipefail
cd "$(dirname "$0")"
fixtures="$PWD"
scratch="$fixtures/../../../../target/fixture-build"
mkdir -p "$scratch"
export ZIG_GLOBAL_CACHE_DIR="$scratch/global-cache"
export ZIG_LOCAL_CACHE_DIR="$scratch/local-cache"
src="$fixtures/chain.c"
build_path=/libferry-fixture/build-only

build_elf() {
    local rid=$1 target=$2
    local out="$fixtures/binaries/$rid"
    mkdir -p "$out"
    zig cc -target "$target" -Os -s -shared -fPIC -DBUILD_C "$src" \
        -Wl,-soname,libc-fixture.so.1 -Wl,--version-script,"$fixtures/chain.map" \
        -o "$out/libc-fixture.so.1"
    zig cc -target "$target" -Os -s -shared -fPIC -DBUILD_B "$src" \
        "$out/libc-fixture.so.1" -Wl,-soname,libb.so.1 \
        -Wl,--version-script,"$fixtures/chain.map" \
        -Wl,-rpath,"$build_path" -o "$out/libb.so.1"
    zig cc -target "$target" -Os -s -shared -fPIC -DBUILD_A "$src" \
        "$out/libb.so.1" -Wl,-soname,liba.so \
        -Wl,-rpath,"$build_path" -o "$out/liba.so"
    zig cc -target "$target" -Os -s "$src" "$out/liba.so" \
        -Wl,-rpath,"$build_path" -o "$out/fixture"
}

build_macho() {
    local rid=$1 target=$2
    local out="$fixtures/binaries/$rid"
    mkdir -p "$out"
    zig cc -target "$target" -Os -shared -fPIC -DBUILD_C "$src" \
        -Wl,-headerpad,0x1000 -Wl,-install_name,@rpath/libc-fixture.1.dylib -o "$out/libc-fixture.1.dylib"
    zig cc -target "$target" -Os -shared -fPIC -DBUILD_B "$src" \
        "$out/libc-fixture.1.dylib" -Wl,-headerpad,0x1000 -Wl,-install_name,@rpath/libb.1.dylib \
        -Wl,-rpath,"$build_path" -o "$out/libb.1.dylib"
    zig cc -target "$target" -Os -shared -fPIC -DBUILD_A "$src" \
        "$out/libb.1.dylib" -Wl,-headerpad,0x1000 -Wl,-install_name,@rpath/liba.dylib \
        -Wl,-rpath,"$build_path" -o "$out/liba.dylib"
    zig cc -target "$target" -Os "$src" "$out/liba.dylib" \
        -Wl,-headerpad,0x1000 -Wl,-rpath,"$build_path" -o "$out/fixture"
}

build_pe() {
    local out="$fixtures/binaries/win-x64"
    mkdir -p "$out"
    zig cc -target x86_64-windows-gnu -Os -s -shared -DBUILD_C "$src" \
        -o "$out/c-dependency.dll"
    zig cc -target x86_64-windows-gnu -Os -s -shared -DBUILD_B "$src" \
        "$out/c-dependency.dll" -o "$out/b-dependency.dll"
    zig cc -target x86_64-windows-gnu -Os -s -shared -DBUILD_A "$src" \
        "$out/b-dependency.dll" -o "$out/a.dll"
    zig cc -target x86_64-windows-gnu -Os -s "$src" "$out/a.dll" -o "$out/fixture.exe"
    # Zig emits an import archive alongside these DLLs. Only the runtime
    # binaries are test inputs.
    rm -f "$out/chain.lib"
}

build_forwarder() {
    local out="$fixtures/binaries/win-forwarder"
    mkdir -p "$out"
    zig cc -target x86_64-windows-gnu -Os -s -shared \
        "$fixtures/forward.c" "$fixtures/forward.def" -o "$out/b-dependency.dll"
    rm -f "$out/forward.lib"
}

build_elf linux-x64 x86_64-linux-gnu.2.35
build_elf linux-arm64 aarch64-linux-gnu.2.35
build_macho osx-x64 x86_64-macos
build_macho osx-arm64 aarch64-macos
build_pe
build_forwarder

mkdir -p binaries/osx-fat
for name in liba.dylib libb.1.dylib libc-fixture.1.dylib fixture; do
    lipo -create "binaries/osx-x64/$name" "binaries/osx-arm64/$name" \
        -output "binaries/osx-fat/$name"
done

file binaries/*/*
