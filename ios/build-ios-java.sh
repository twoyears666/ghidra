#!/bin/bash
# Build a self-contained iOS (rootless jailbreak, arm64) Ghidra 11.0.3 package:
#   - Native C++ decompiler / SLEIGH compiler / Mach-O CLI (cross-compiled for iOS)
#   - Bundled OpenJDK 17 JRE for iOS arm64 (pseudo-signed with ldid)
#   - Minimal headless Java distribution (analyzeHeadless)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CPP="$ROOT/Ghidra/Features/Decompiler/src/decompile/cpp"
LANG_SRC="$ROOT/Ghidra/Processors/AARCH64/data/languages"
OUT="$ROOT/build/ios-java"
DEB_ROOT="$OUT/deb"
SDK_VERSION=16.5
JRE_URL="https://github.com/PojavLauncherTeam/android-openjdk-build-multiarch/releases/download/jre17-ca01427/jre17-arm64-20220817-release.tar.xz"
LDID_URL="https://github.com/ProcursusTeam/ldid/releases/download/v2.1.5-procursus8/ldid_linux_x86_64"

echo "==> Installing build dependencies"
sudo apt-get update -qq
sudo apt-get install -y -qq clang lld llvm openjdk-17-jdk-headless xz-utils unzip curl

echo "==> Fetching iPhoneOS${SDK_VERSION}.sdk"
rm -rf "$OUT"
mkdir -p "$OUT/lang" "$OUT/jre" "$DEB_ROOT/DEBIAN" "$OUT/hostobj"
curl -fsSL -o "$OUT/sdk.tar.xz" \
  "https://github.com/theos/sdks/releases/download/master-146e41f/iPhoneOS${SDK_VERSION}.sdk.tar.xz"
tar -xf "$OUT/sdk.tar.xz" -C "$OUT"
SDK="$OUT/iPhoneOS${SDK_VERSION}.sdk"
echo "==> SDK: $SDK"

echo "==> Fetching ldid"
curl -fsSL -o "$OUT/ldid" "$LDID_URL"
chmod +x "$OUT/ldid"

# ---------------------------------------------------------------------------
# 1. Host sleigh compiler -> generate AARCH64.sla
# ---------------------------------------------------------------------------
echo "==> Building host sleigh compiler"
(
  cd "$CPP"
  clang++ -std=c++11 -O2 -w -o "$OUT/sleigh-host" \
    marshal.cc space.cc float.cc address.cc pcoderaw.cc translate.cc opcodes.cc \
    globalcontext.cc sleigh.cc pcodecompile.cc sleighbase.cc \
    slghsymbol.cc slghpatexpress.cc slghpattern.cc semantics.cc context.cc \
    filemanage.cc slgh_compile.cc xml.cc pcodeparse.cc slghparse.cc slghscan.cc
)
"$OUT/sleigh-host" "$LANG_SRC/AARCH64.slaspec" "$OUT/lang/AARCH64.sla"
cp "$LANG_SRC/AARCH64.pspec" "$LANG_SRC/AARCH64.cspec" "$OUT/lang/"
cat > "$OUT/lang/AARCH64.ldefs" <<'EOF'
<?xml version="1.1" encoding="UTF-8"?>
<language_definitions>
  <language processor="AARCH64" endian="little" size="64" variant="v8A"
           version="1.6" slafile="AARCH64.sla" processorspec="AARCH64.pspec"
           id="AARCH64:LE:64:v8A">
    <description>AArch64 v8-A little-endian (iOS port)</description>
    <compiler name="default" spec="AARCH64.cspec" id="default"/>
  </language>
</language_definitions>
EOF

# ---------------------------------------------------------------------------
# 2. Cross-compile iOS arm64 native decompiler binaries
# ---------------------------------------------------------------------------
echo "==> Cross-compiling iOS arm64 native decompiler"
mkdir -p "$CPP"/{com_dbg,com_opt,test_dbg,ghi_dbg,ghi_opt,sla_dbg,sla_opt}
IOS_CXX="clang++ -std=c++11 -target arm64-apple-ios15.0 -fuse-ld=lld"
IOS_FLAGS="-w -ffunction-sections -fdata-sections -Wl,-dead_strip -Wl,-platform_version,ios,15.0,15.0"
make -C "$CPP" -j4 ios OS=iOS IOS_SDK="$SDK" \
  CXX="$IOS_CXX" \
  ARCH_TYPE="-arch arm64 -isysroot $SDK -miphoneos-version-min=15.0" \
  ADDITIONAL_FLAGS="$IOS_FLAGS"

STRIP="$(command -v llvm-strip || true)"
for bin in ios_cli ghidra_opt sleigh_opt; do
  [ -n "$STRIP" ] && "$STRIP" -x "$CPP/$bin" || true
  "$OUT/ldid" -S "$CPP/$bin"
done

# ---------------------------------------------------------------------------
# 3. Fetch and pseudo-sign OpenJDK 17 JRE for iOS arm64
# ---------------------------------------------------------------------------
echo "==> Fetching OpenJDK 17 JRE for iOS arm64"
curl -fsSL -o "$OUT/jre17.tar.xz" "$JRE_URL"
tar -xf "$OUT/jre17.tar.xz" -C "$OUT/jre" --strip-components=0
find "$OUT/jre" -type f \( -name '*.dylib' -o -path '*/bin/*' -o -name 'jspawnhelper' \) \
  -exec "$OUT/ldid" -S {} \;

# ---------------------------------------------------------------------------
# 4. Fetch Ghidra 11.0.3 Java distribution (platform-independent bytecode)
# ---------------------------------------------------------------------------
echo "==> Fetching Ghidra 11.0.3 Java distribution"
curl -fsSL -o "$OUT/ghidra.zip" \
  "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.0.3_build/ghidra_11.0.3_PUBLIC_20240410.zip"
mkdir -p "$OUT/ghidra-dist"
unzip -q "$OUT/ghidra.zip" -d "$OUT/ghidra-dist"
GH="$(find "$OUT/ghidra-dist" -maxdepth 1 -type d -name 'ghidra_*' | head -1)"

# Keep only the modules needed for headless analysis + AArch64 decompilation
find "$GH/Ghidra" -mindepth 1 -maxdepth 1 -type d | while read -r d; do
  case "$(basename "$d")" in
    Configurations|Framework|RuntimeScripts) ;;
    Features)
      find "$d" -mindepth 1 -maxdepth 1 -type d | while read -r f; do
        case "$(basename "$f")" in Base|Decompiler) ;; *) rm -rf "$f" ;; esac
      done ;;
    Processors)
      find "$d" -mindepth 1 -maxdepth 1 -type d | while read -r f; do
        case "$(basename "$f")" in AARCH64) ;; *) rm -rf "$f" ;; esac
      done ;;
    *) rm -rf "$d" ;;
  esac
done
rm -rf "$GH/GhidraDocs" "$GH/GhidraBuild" "$GH/GPL" "$GH/eclipse" "$GH/docker" \
       "$GH/gradle" "$GH/gradlew" "$GH/gradlew.bat" "$GH/src" "$GH/.github" \
       "$GH/docs" "$GH/Extensions" "$GH/server" "$GH/licenses" \
       "$GH/bom.json" "$GH/ghidraRun"

find "$GH" -type f \( -name '*.bat' -o -name '*.ps1' -o -name '*.exe' \) -delete
rm -rf "$GH/Ghidra/Features/Decompiler/os"/*

# Overlay native iOS binaries where Ghidra's Java decompiler expects them.
# On iOS `os.name` == Darwin and `os.arch` == aarch64 -> mac_arm_64.
mkdir -p "$GH/Ghidra/Features/Decompiler/os/mac_arm_64"
cp "$CPP/ghidra_opt" "$GH/Ghidra/Features/Decompiler/os/mac_arm_64/decompile"
cp "$CPP/sleigh_opt" "$GH/Ghidra/Features/Decompiler/os/mac_arm_64/sleigh"

# Keep upstream .ldefs/.opinion/.pspec/.cspec/.slaspec/.sinc and AppleSilicon .sla
# (AutoImporter maps iOS Mach-O to AARCH64:LE:64:AppleSilicon), drop unused BE .sla
LDIR="$GH/Ghidra/Processors/AARCH64/data/languages"
find "$LDIR" -type f -name '*.sla' ! -name 'AARCH64_AppleSilicon.sla' -delete
cp "$OUT/lang/AARCH64.sla" "$LDIR/"

# ---------------------------------------------------------------------------
# 5. Assemble rootless .deb (/var/jb prefix)
# ---------------------------------------------------------------------------
echo "==> Packing rootless .deb with bundled Java"
GH_DEST="$DEB_ROOT/var/jb/usr/share/ghidra-ios"
mkdir -p "$DEB_ROOT/var/jb/usr/bin" "$GH_DEST" "$GH_DEST/jre" \
         "$DEB_ROOT/var/jb/usr/share/doc/ghidra-ios"

cp -a "$GH/." "$GH_DEST/"
mkdir -p "$GH_DEST/languages" "$GH_DEST/lib/ios"
cp "$OUT/lang/"* "$GH_DEST/languages/"
cp -a "$OUT/jre/." "$GH_DEST/jre/"
# Compile tiny iOS-safe headless launcher (bypasses AWT Taskbar on iOS)
/usr/lib/jvm/java-17-openjdk-amd64/bin/javac --release 17 \
  -cp "$GH_DEST/Ghidra/Framework/Utility/lib/Utility.jar" \
  -d "$GH_DEST/lib/ios" "$ROOT/ios/IosHeadless.java"
cp "$CPP/ios_cli"           "$DEB_ROOT/var/jb/usr/bin/ghidra-decomp"
cp "$CPP/ghidra_opt"        "$DEB_ROOT/var/jb/usr/bin/ghidra-decompile"
cp "$CPP/sleigh_opt"        "$DEB_ROOT/var/jb/usr/bin/ghidra-sleigh"
cp "$ROOT/ios/ghidra-ios"       "$DEB_ROOT/var/jb/usr/bin/"
cp "$ROOT/ios/ghidra-headless"  "$DEB_ROOT/var/jb/usr/bin/"
cp "$ROOT/ios/README-java.md"   "$DEB_ROOT/var/jb/usr/share/doc/ghidra-ios/README.md"
cp "$ROOT/ios/control-java"     "$DEB_ROOT/DEBIAN/control"
chmod 0755 "$DEB_ROOT/var/jb/usr/bin/"*

dpkg-deb -Zgzip --build "$DEB_ROOT" "$OUT/ghidra-ios-java_iphoneos-arm64.deb"
echo "==> Done: $OUT/ghidra-ios-java_iphoneos-arm64.deb"
ls -lh "$OUT/ghidra-ios-java_iphoneos-arm64.deb"
du -sh "$GH_DEST" "$GH_DEST/jre"
