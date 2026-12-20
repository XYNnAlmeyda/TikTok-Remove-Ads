#!/usr/bin/env python3
"""
Cross-platform build script for TikTok NoAds (LSPosed Module + Non-Rooted Auto-Patcher).
Works on Windows, macOS, and Linux (including GitHub Actions) with only JDK 11+ and Android SDK build-tools.

Usage:
    python scripts/build.py
    python scripts/build.py --only lsposed
    python scripts/build.py --only patcher
    python scripts/build.py --keystore /path/to/release.jks --ks-pass secret --ks-alias myalias
"""

import argparse
import glob
import os
import platform
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST_DIR = os.path.join(ROOT, "dist")
BUILD_DIR = os.path.join(ROOT, "build")

IS_WIN = platform.system() == "Windows"
EXE = ".exe" if IS_WIN else ""
CP_SEP = ";" if IS_WIN else ":"


def run(cmd, label):
    print(f"==> {label}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout.strip():
        print(r.stdout.strip(), flush=True)
    if r.stderr.strip():
        print(r.stderr.strip(), flush=True)
    if r.returncode != 0:
        raise RuntimeError(f"{label} failed (exit code {r.returncode})")


def find_jdk_tool(name):
    # 1. JAVA_HOME
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        p = os.path.join(java_home, "bin", name + EXE)
        if os.path.isfile(p):
            return p
    # 2. PATH
    found = shutil.which(name)
    if found:
        return found
    # 3. Android Studio bundled JBR (Windows/macOS/Linux common locations)
    candidates = [
        r"C:\Program Files\Android\Android Studio\jbr\bin",
        "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin",
        "/usr/lib/jvm/java-17-openjdk-amd64/bin",
        "/usr/lib/jvm/java-21-openjdk-amd64/bin",
    ]
    for base in candidates:
        p = os.path.join(base, name + EXE)
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(f"Could not find JDK tool '{name}'. Install JDK 11+ or set JAVA_HOME.")


def find_android_sdk():
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env)
        if val and os.path.isdir(val):
            return val
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, "AppData", "Local", "Android", "Sdk"),
        os.path.join(home, "Android", "Sdk"),
        os.path.join(home, "Library", "Android", "sdk"),
        "/usr/local/lib/android/sdk",
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    raise FileNotFoundError("Could not find Android SDK. Set ANDROID_HOME or ANDROID_SDK_ROOT.")


def pick_highest_dir(parent, prefix=""):
    if not os.path.isdir(parent):
        raise FileNotFoundError(f"Directory not found: {parent}")
    entries = []
    for name in os.listdir(parent):
        full = os.path.join(parent, name)
        if os.path.isdir(full) and name.startswith(prefix):
            ver_part = name[len(prefix):]
            nums = []
            for tok in ver_part.replace("-", ".").split("."):
                try:
                    nums.append(int(tok))
                except ValueError:
                    nums.append(0)
            entries.append((nums, full))
    if not entries:
        raise FileNotFoundError(f"No matching versions in {parent}")
    entries.sort(key=lambda x: x[0])
    return entries[-1][1]


def resolve_toolchain():
    sdk = find_android_sdk()
    platform_dir = pick_highest_dir(os.path.join(sdk, "platforms"), "android-")
    build_tools_dir = pick_highest_dir(os.path.join(sdk, "build-tools"))
    tools = {
        "java": find_jdk_tool("java"),
        "javac": find_jdk_tool("javac"),
        "keytool": find_jdk_tool("keytool"),
        "android_jar": os.path.join(platform_dir, "android.jar"),
        "aapt2": os.path.join(build_tools_dir, "aapt2" + EXE),
        "d8_jar": os.path.join(build_tools_dir, "lib", "d8.jar"),
        "zipalign": os.path.join(build_tools_dir, "zipalign" + EXE),
        "apksigner_jar": os.path.join(build_tools_dir, "lib", "apksigner.jar"),
    }
    for k, v in tools.items():
        if not os.path.isfile(v):
            raise FileNotFoundError(f"Missing toolchain binary '{k}' at {v}")
    print(f"Using Android platform: {os.path.basename(platform_dir)}", flush=True)
    print(f"Using Build-Tools:      {os.path.basename(build_tools_dir)}", flush=True)
    return tools


def ensure_keystore(tools, ks_path, ks_pass, ks_alias):
    if os.path.isfile(ks_path):
        return ks_path
    os.makedirs(os.path.dirname(ks_path), exist_ok=True)
    run([
        tools["keytool"], "-genkeypair", "-v",
        "-keystore", ks_path,
        "-storetype", "PKCS12",
        "-storepass", ks_pass,
        "-alias", ks_alias,
        "-keypass", ks_pass,
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-dname", "CN=TikTok NoAds, OU=OpenSource, O=TikTokNoAds, L=Internet, ST=None, C=US",
    ], f"Generate PKCS12 keystore -> {ks_path}")
    return ks_path


def sign_and_verify(tools, unsigned_apk, out_apk, ks_path, ks_pass, ks_alias):
    aligned_apk = unsigned_apk + ".aligned.apk"
    run([tools["zipalign"], "-f", "4", unsigned_apk, aligned_apk], f"zipalign {os.path.basename(out_apk)}")
    os.makedirs(os.path.dirname(out_apk), exist_ok=True)
    if os.path.exists(out_apk):
        os.remove(out_apk)
    run([
        tools["java"], "-Xmx1G", "-jar", tools["apksigner_jar"], "sign",
        "--ks", ks_path,
        "--ks-pass", f"pass:{ks_pass}",
        "--ks-key-alias", ks_alias,
        "--key-pass", f"pass:{ks_pass}",
        "--v1-signing-enabled", "true",
        "--v2-signing-enabled", "true",
        "--v3-signing-enabled", "true",
        "--v4-signing-enabled", "false",
        "--out", out_apk,
        aligned_apk,
    ], f"apksigner sign {os.path.basename(out_apk)}")
    run([tools["java"], "-Xmx1G", "-jar", tools["apksigner_jar"], "verify", "--verbose", out_apk], f"apksigner verify {os.path.basename(out_apk)}")
    run([tools["zipalign"], "-c", "4", out_apk], f"zipalign check {os.path.basename(out_apk)}")


def package_apk(res_apk, classes_dex, unsigned_apk):
    with zipfile.ZipFile(res_apk, "r") as zin, zipfile.ZipFile(unsigned_apk, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for zi in zin.infolist():
            nzi = zipfile.ZipInfo(filename=zi.filename, date_time=zi.date_time)
            nzi.compress_type = zi.compress_type
            zout.writestr(nzi, zin.read(zi.filename))
        with open(classes_dex, "rb") as f:
            zout.writestr("classes.dex", f.read(), compress_type=zipfile.ZIP_DEFLATED)


def build_lsposed(tools, ks_path, ks_pass, ks_alias):
    mod = os.path.join(ROOT, "lsposed-module")
    bdir = os.path.join(BUILD_DIR, "lsposed")
    if os.path.exists(bdir):
        shutil.rmtree(bdir)
    stubs_cls = os.path.join(bdir, "stubs_classes")
    app_cls = os.path.join(bdir, "app_classes")
    gen_dir = os.path.join(bdir, "gen")
    dex_dir = os.path.join(bdir, "dex")
    for d in (stubs_cls, app_cls, gen_dir, dex_dir):
        os.makedirs(d, exist_ok=True)

    stub_files = glob.glob(os.path.join(mod, "xposed_stubs", "**", "*.java"), recursive=True)
    run([tools["javac"], "--release", "11", "-cp", tools["android_jar"], "-d", stubs_cls] + stub_files, "Compile Xposed stubs")

    res_zip = os.path.join(bdir, "compiled_res.zip")
    run([tools["aapt2"], "compile", "--dir", os.path.join(mod, "res"), "-o", res_zip], "aapt2 compile lsposed res")

    res_apk = os.path.join(bdir, "res.apk")
    run([
        tools["aapt2"], "link",
        "-I", tools["android_jar"],
        "--manifest", os.path.join(mod, "AndroidManifest.xml"),
        "-A", os.path.join(mod, "assets"),
        "--java", gen_dir,
        "--min-sdk-version", "24",
        "--target-sdk-version", "35",
        "-o", res_apk,
        res_zip,
    ], "aapt2 link lsposed")

    src_files = glob.glob(os.path.join(mod, "src", "**", "*.java"), recursive=True)
    r_files = glob.glob(os.path.join(gen_dir, "**", "*.java"), recursive=True)
    cp = tools["android_jar"] + CP_SEP + stubs_cls
    run([tools["javac"], "--release", "11", "-cp", cp, "-d", app_cls] + src_files + r_files, "Compile lsposed Java sources")

    class_files = glob.glob(os.path.join(app_cls, "**", "*.class"), recursive=True)
    run([
        tools["java"], "-Xmx1G", "-cp", tools["d8_jar"], "com.android.tools.r8.D8",
        "--min-api", "24", "--release",
        "--lib", tools["android_jar"],
        "--output", dex_dir,
    ] + class_files, "d8 -> lsposed classes.dex")

    unsigned_apk = os.path.join(bdir, "unsigned.apk")
    package_apk(res_apk, os.path.join(dex_dir, "classes.dex"), unsigned_apk)
    out_apk = os.path.join(DIST_DIR, "TikTok-NoAds-LSPosed.apk")
    sign_and_verify(tools, unsigned_apk, out_apk, ks_path, ks_pass, ks_alias)
    print(f"\n[OK] Built {out_apk} ({os.path.getsize(out_apk):,} bytes)\n", flush=True)


def build_patcher(tools, ks_path, ks_pass, ks_alias, embedded_ks_path):
    app = os.path.join(ROOT, "patcher-app")
    bdir = os.path.join(BUILD_DIR, "patcher")
    if os.path.exists(bdir):
        shutil.rmtree(bdir)
    app_cls = os.path.join(bdir, "app_classes")
    gen_dir = os.path.join(bdir, "gen")
    dex_dir = os.path.join(bdir, "dex")
    assets_stage = os.path.join(bdir, "assets")
    for d in (app_cls, gen_dir, dex_dir, assets_stage):
        os.makedirs(d, exist_ok=True)

    # Embed on-device signing keystore into staged assets/ (keeps repo clean of binary keystores)
    shutil.copy2(embedded_ks_path, os.path.join(assets_stage, "noads_release.jks"))

    # Extract pure-Java com/android/apksig/** from Android SDK's apksigner.jar
    apksig_jar = os.path.join(bdir, "apksig_only.jar")
    kept = 0
    with zipfile.ZipFile(tools["apksigner_jar"], "r") as zin, zipfile.ZipFile(apksig_jar, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for zi in zin.infolist():
            if zi.filename.startswith("com/android/apksig/") and zi.filename.endswith(".class"):
                zout.writestr(zi.filename, zin.read(zi.filename))
                kept += 1
    print(f"Extracted {kept} com.android.apksig classes -> {apksig_jar}", flush=True)

    res_zip = os.path.join(bdir, "compiled_res.zip")
    run([tools["aapt2"], "compile", "--dir", os.path.join(app, "res"), "-o", res_zip], "aapt2 compile patcher res")

    res_apk = os.path.join(bdir, "res.apk")
    run([
        tools["aapt2"], "link",
        "-I", tools["android_jar"],
        "--manifest", os.path.join(app, "AndroidManifest.xml"),
        "-A", assets_stage,
        "--java", gen_dir,
        "--min-sdk-version", "24",
        "--target-sdk-version", "35",
        "-o", res_apk,
        res_zip,
    ], "aapt2 link patcher")

    src_files = glob.glob(os.path.join(app, "src", "**", "*.java"), recursive=True)
    r_files = glob.glob(os.path.join(gen_dir, "**", "*.java"), recursive=True)
    cp = tools["android_jar"] + CP_SEP + apksig_jar
    run([tools["javac"], "--release", "11", "-cp", cp, "-d", app_cls] + src_files + r_files, "Compile patcher Java sources")

    class_files = glob.glob(os.path.join(app_cls, "**", "*.class"), recursive=True)
    run([
        tools["java"], "-Xmx1G", "-cp", tools["d8_jar"], "com.android.tools.r8.D8",
        "--min-api", "24", "--release",
        "--lib", tools["android_jar"],
        "--output", dex_dir,
        apksig_jar,
    ] + class_files, "d8 -> patcher classes.dex")

    unsigned_apk = os.path.join(bdir, "unsigned.apk")
    package_apk(res_apk, os.path.join(dex_dir, "classes.dex"), unsigned_apk)
    out_apk = os.path.join(DIST_DIR, "TikTok-NoAds-Patcher.apk")
    sign_and_verify(tools, unsigned_apk, out_apk, ks_path, ks_pass, ks_alias)
    print(f"\n[OK] Built {out_apk} ({os.path.getsize(out_apk):,} bytes)\n", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Build TikTok NoAds APKs (LSPosed + Non-Rooted Patcher)")
    parser.add_argument("--only", choices=["all", "lsposed", "patcher"], default="all")
    parser.add_argument("--keystore", default=os.environ.get("KEYSTORE_PATH", os.path.join(BUILD_DIR, "noads_release.jks")))
    parser.add_argument("--ks-pass", default=os.environ.get("KEYSTORE_PASS", "noads123456"))
    parser.add_argument("--ks-alias", default=os.environ.get("KEY_ALIAS", "tiktok_noads"))
    parser.add_argument(
        "--embedded-keystore",
        default=os.environ.get("EMBEDDED_KEYSTORE_PATH", ""),
        help="Optional separate PKCS12 keystore (alias=tiktok_noads, pass=noads123456) bundled into Patcher assets/",
    )
    args = parser.parse_args()

    tools = resolve_toolchain()
    ks_path = ensure_keystore(tools, args.keystore, args.ks_pass, args.ks_alias)

    # Embedded keystore used by the on-device patcher expects alias 'tiktok_noads' and pass 'noads123456'
    if args.embedded_keystore:
        embedded_ks = ensure_keystore(tools, args.embedded_keystore, "noads123456", "tiktok_noads")
    elif args.ks_alias == "tiktok_noads" and args.ks_pass == "noads123456":
        embedded_ks = ks_path
    else:
        embedded_ks = ensure_keystore(tools, os.path.join(BUILD_DIR, "patcher_embedded.jks"), "noads123456", "tiktok_noads")

    os.makedirs(DIST_DIR, exist_ok=True)

    if args.only in ("all", "lsposed"):
        build_lsposed(tools, ks_path, args.ks_pass, args.ks_alias)
    if args.only in ("all", "patcher"):
        build_patcher(tools, ks_path, args.ks_pass, args.ks_alias, embedded_ks)

    print("All requested APKs built successfully in:", DIST_DIR)


if __name__ == "__main__":
    main()
