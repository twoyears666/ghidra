# Ghidra iOS (with bundled Java 17)

iOS arm64 port of NSA Ghidra 11.0.3 for rootless jailbreak (`/var/jb`), based on
`Ghidra_11.0.3_build` with Windows/Linux host code removed and macOS/Darwin native
build adapted to iOS. Bundles OpenJDK 17 JRE for iOS arm64 so Java headless
analysis works without installing Java separately.

## Contents

- `ghidra-headless` — `analyzeHeadless` with bundled JRE and iOS-safe JVM flags
- `ghidra-ios` / `ghidra-decomp` — native CLI decompiler with Mach-O loader
- `ghidra-decompile` / `ghidra-sleigh` — native decompiler engine + SLEIGH compiler
- `/var/jb/usr/share/ghidra-ios/jre` — bundled OpenJDK 17.0.5 JRE
- `/var/jb/usr/share/ghidra-ios/ghidra` — minimal headless Ghidra distribution

## Usage

```sh
ghidra-headless -import /var/jb/usr/bin/ls -postScript DecompileAll.java
ghidra-ios /var/jb/usr/bin/ls
ghidra-ios /var/jb/usr/bin/ls _argmatch
```

If JIT is available (e.g. via a jailbreakd JIT helper), set `GHIDRA_IOS_JIT=1`;
otherwise the bundled JVM runs in interpreter mode (`-Xint`).
