#!/bin/bash
# Cross-compile a minimal iOS (rootless jailbreak, arm64) CLI-only Ghidra decompiler
# on Ubuntu using clang/lld and the iPhoneOS SDK. No macOS runner required.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CPP="$ROOT/Ghidra/Features/Decompiler/src/decompile/cpp"
LANG_SRC="$ROOT/Ghidra/Processors/AARCH64/data/languages"
OUT="$ROOT/build/ios"
DEB_ROOT="$OUT/deb"
SDK_VERSION=16.5
SDK_URL="https://github.com/theos/sdks/releases/download/master-146e41f/iPhoneOS${SDK_VERSION}.sdk.tar.xz"

echo "==> Installing clang/lld"
sudo apt-get update -qq
sudo apt-get install -y -qq clang lld llvm xz-utils

echo "==> Fetching iPhoneOS${SDK_VERSION}.sdk"
rm -rf "$OUT"
mkdir -p "$OUT/lang" "$DEB_ROOT/DEBIAN" "$OUT/hostobj"
curl -fsSL -o "$OUT/sdk.tar.xz" "$SDK_URL"
tar -xf "$OUT/sdk.tar.xz" -C "$OUT"
SDK="$OUT/iPhoneOS${SDK_VERSION}.sdk"
echo "==> SDK: $SDK"

# ---------------------------------------------------------------------------
# 1. Host sleigh compiler -> generate AARCH64.sla
# ---------------------------------------------------------------------------
echo "==> Building host sleigh compiler"
(
  cd "$CPP"
  for f in ../zlib/*.c; do
    clang -O2 -w -DNO_GZIP -c "$f" -o "$OUT/hostobj/$(basename "$f" .c).o"
  done
  clang++ -std=c++11 -O2 -w -DLOCAL_ZLIB -o "$OUT/sleigh-host" \
    marshal.cc space.cc float.cc address.cc pcoderaw.cc translate.cc opcodes.cc \
    metatype.cc globalcontext.cc sleigh.cc pcodecompile.cc sleighbase.cc \
    slghsymbol.cc slghpatexpress.cc slghpattern.cc semantics.cc context.cc \
    slaformat.cc compression.cc filemanage.cc slgh_compile.cc xml.cc \
    pcodeparse.cc slghparse.cc slghscan.cc "$OUT/hostobj"/*.o
)
"$OUT/sleigh-host" "$LANG_SRC/AARCH64.slaspec" "$OUT/lang/AARCH64.sla"

# Minimal language specs (only AARCH64:LE:64:v8A, compiler default)
cp "$LANG_SRC/AARCH64.pspec" "$LANG_SRC/AARCH64.cspec" "$OUT/lang/"
cat > "$OUT/lang/AARCH64.ldefs" <<'EOF'
<?xml version="1.1" encoding="UTF-8"?>
<language_definitions>
  <language processor="AARCH64"
           endian="little"
           size="64"
           variant="v8A"
           version="1.6"
           slafile="AARCH64.sla"
           processorspec="AARCH64.pspec"
           id="AARCH64:LE:64:v8A">
    <description>AArch64 v8-A little-endian (iOS CLI port)</description>
    <compiler name="default" spec="AARCH64.cspec" id="default"/>
  </language>
</language_definitions>
EOF

# ---------------------------------------------------------------------------
# 2. Cross-compile iOS arm64 CLI binaries (macOS/Darwin-derived Makefile)
# ---------------------------------------------------------------------------
echo "==> Cross-compiling iOS arm64 decompiler binaries"
IOS_CXX="clang++ -std=c++11 -target arm64-apple-ios15.0 -fuse-ld=lld"
IOS_FLAGS="-w -ffunction-sections -fdata-sections -Wl,-dead_strip -Wl,-platform_version,ios,15.0,15.0"
make -C "$CPP" -j4 ios OS=iOS IOS_SDK="$SDK" \
  CXX="$IOS_CXX" \
  ARCH_TYPE="-arch arm64 -isysroot $SDK -miphoneos-version-min=15.0" \
  ADDITIONAL_FLAGS="$IOS_FLAGS"

# Pseudo-sign with ldid (required by AMFI on rootless jailbroken iOS)
echo "==> Fetching ldid for signing"
curl -fsSL -o "$OUT/ldid" \
  https://github.com/ProcursusTeam/ldid/releases/download/v2.1.5-procursus8/ldid_linux_x86_64
chmod +x "$OUT/ldid"

cp "$CPP/ios_cli"    "$OUT/ghidra-decomp"
cp "$CPP/ghidra_opt" "$OUT/ghidra-decompile"
cp "$CPP/sleigh_opt" "$OUT/ghidra-sleigh"
STRIP="$(command -v llvm-strip || true)"
for bin in ghidra-decomp ghidra-decompile ghidra-sleigh; do
  [ -n "$STRIP" ] && "$STRIP" -x "$OUT/$bin" || true
  "$OUT/ldid" -S "$OUT/$bin"
done

# ---------------------------------------------------------------------------
# 3. Assemble rootless .deb (/var/jb prefix)
# ---------------------------------------------------------------------------
echo "==> Packing rootless .deb"
mkdir -p "$DEB_ROOT/var/jb/usr/bin" \
         "$DEB_ROOT/var/jb/usr/share/ghidra-ios/languages" \
         "$DEB_ROOT/var/jb/usr/share/doc/ghidra-ios"

cp "$OUT/ghidra-decomp"    "$DEB_ROOT/var/jb/usr/bin/"
cp "$OUT/ghidra-decompile" "$DEB_ROOT/var/jb/usr/bin/"
cp "$OUT/ghidra-sleigh"    "$DEB_ROOT/var/jb/usr/bin/"
cp "$OUT/lang/"*           "$DEB_ROOT/var/jb/usr/share/ghidra-ios/languages/"
cp "$ROOT/ios/ghidra-ios"  "$DEB_ROOT/var/jb/usr/bin/"
cp "$ROOT/ios/README.md"   "$DEB_ROOT/var/jb/usr/share/doc/ghidra-ios/"
cp "$ROOT/ios/control"     "$DEB_ROOT/DEBIAN/control"
chmod 0755 "$DEB_ROOT/var/jb/usr/bin/"*

dpkg-deb -Zgzip --build "$DEB_ROOT" "$OUT/ghidra-ios_iphoneos-arm64.deb"

echo "==> Done: $OUT/ghidra-ios_iphoneos-arm64.deb"
ls -lh "$OUT"/ghidra-* "$OUT"/ghidra-ios_iphoneos-arm64.deb
