#!/bin/bash
# Build a minimal iOS (rootless jailbreak, arm64) CLI-only Ghidra decompiler.
# Runs on macOS with Xcode (GitHub Actions macos-15).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CPP="$ROOT/Ghidra/Features/Decompiler/src/decompile/cpp"
LANG_SRC="$ROOT/Ghidra/Processors/AARCH64/data/languages"
OUT="$ROOT/build/ios"
DEB_ROOT="$OUT/deb"
IOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"

echo "==> iOS SDK: $IOS_SDK"
rm -rf "$OUT"
mkdir -p "$OUT/lang" "$DEB_ROOT/DEBIAN"

# ---------------------------------------------------------------------------
# 1. Host (macOS arm64) sleigh compiler -> generate AARCH64.sla
# ---------------------------------------------------------------------------
echo "==> Building host sleigh compiler"
make -C "$CPP" -j3 sleigh_opt CXX="clang++ -std=c++11" OS=Darwin
"$CPP/sleigh_opt" "$LANG_SRC/AARCH64.slaspec" "$OUT/lang/AARCH64.sla"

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
# 2. Cross-compile iOS arm64 CLI binaries (derived from macOS/Darwin config)
# ---------------------------------------------------------------------------
echo "==> Cross-compiling iOS arm64 decompiler binaries"
make -C "$CPP" -j3 ios OS=iOS IOS_SDK="$IOS_SDK"

# Strip & pseudo-sign with ldid (required by AMFI on rootless jailbroken iOS)
if [ ! -x "$OUT/ldid" ]; then
  echo "==> Fetching ldid for signing"
  case "$(uname -m)" in
    arm64)  LDID_BIN=ldid_macosx_arm64 ;;
    x86_64) LDID_BIN=ldid_macosx_x86_64 ;;
    *)      echo "Unsupported host architecture: $(uname -m)" >&2; exit 1 ;;
  esac
  curl -fsSL -o "$OUT/ldid" \
    "https://github.com/ProcursusTeam/ldid/releases/download/v2.1.5-procursus8/$LDID_BIN"
  chmod +x "$OUT/ldid"
fi

 cp "$CPP/ios_cli"    "$OUT/ghidra-decomp"
 cp "$CPP/ghidra_opt" "$OUT/ghidra-decompile"
 cp "$CPP/sleigh_opt" "$OUT/ghidra-sleigh"
for bin in ghidra-decomp ghidra-decompile ghidra-sleigh; do
  strip -x "$OUT/$bin"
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
chmod 0755 "$DEB_ROOT/var/jb/usr/bin/"* "$DEB_ROOT/DEBIAN/control"

printf '2.0\n' > "$OUT/debian-binary"
tar -czf "$OUT/control.tar.gz" -C "$DEB_ROOT/DEBIAN" control
tar -czf "$OUT/data.tar.gz" -C "$DEB_ROOT" var
(cd "$OUT" && ar rcs ghidra-ios_iphoneos-arm64.deb debian-binary control.tar.gz data.tar.gz)

echo "==> Done: $OUT/ghidra-ios_iphoneos-arm64.deb"
ls -lh "$OUT"/ghidra-* "$OUT"/ghidra-ios_iphoneos-arm64.deb
