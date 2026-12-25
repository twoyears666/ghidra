# Ghidra iOS CLI (rootless jailbreak, arm64)

This is an iOS-only fork of [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra)
with Windows and Linux host code removed and its macOS/Darwin native build adapted
for cross-compilation to rootless jailbroken iOS (`iphoneos-arm64`).

## What is included

- **Native C++ decompiler engine only** — no Java, no GUI, no GNU BFD.
- `ghidra-decomp` — standalone interactive/scriptable CLI decompiler with a native
  Mach-O load image (`loadimage_macho.cc`, thin/fat arm64, segment mapping,
  `LC_SYMTAB` function symbols, sections).
- `ghidra-decompile` — Ghidra's native `decompile` RPC binary (for use with a
  Java Ghidra host if one is installed).
- `ghidra-sleigh` — SLEIGH language compiler.
- `AARCH64.sla` + minimal `AARCH64.ldefs` / `.pspec` / `.cspec` (~2 MB).
- All binaries are `strip -x` + `ldid -S` pseudo-signed.

## Build

GitHub Actions (`.github/workflows/build-ios-cli.yml`) runs on `ubuntu-latest`,
cross-compiles with clang/lld against the iPhoneOS SDK, and uploads
`ghidra-ios_iphoneos-arm64.deb`. An Xcode-based `ios/build-ios.sh` is also provided.

## Install (rootless iOS, e.g. Dopamine)

```sh
dpkg -i ghidra-ios_iphoneos-arm64.deb
```

## Usage

```sh
ghidra-ios /var/jb/usr/bin/ls                       # decompile Mach-O entry point
ghidra-ios /var/jb/usr/bin/ls 0x100001234           # decompile at address
ghidra-ios /var/jb/usr/bin/ls _argmatch             # decompile named symbol
ghidra-ios -c 'load file /path/to/bin; entry; decompile; print C; quit'
ghidra-ios                                          # interactive console
```

Raw decompiler commands are Ghidra's standard console commands (`load file`,
`read symbols`, `load function`, `load addr`, `decompile`, `print C`, `disassemble`,
`produce C`, etc.).
