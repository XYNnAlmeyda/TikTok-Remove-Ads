# TikTok NoAds (Rooted LSPosed + Non-Rooted Auto-Patcher)

Open-source ad-removal tools for TikTok (`com.ss.android.ugc.trill` and `com.zhiliaoapp.musically`) focused on removing **FYP feed ads, Splash/TopView ads, and AI Drama / Short Drama / Minis interstitial & blocking ads** — while keeping organic AI Drama on your For You Page and leaving optional user-initiated rewarded episode-unlock ads untouched.

Two standalone Android apps are included in this repository:

| App | Mode | Play Store Updates | "Continue with Google" OAuth |
| :--- | :--- | :--- | :--- |
| **`TikTok-NoAds-LSPosed.apk`** | **Rooted** (KernelSU / Magisk + LSPosed) | Automatic (update Play Store TikTok directly) | Works natively (APK untouched) |
| **`TikTok-NoAds-Patcher.apk`** | **Non-Rooted** (On-device Auto-Patcher) | Re-patch Play Store Split APKs or APKMirror `.apk`/`.apkm`/`.apks` in-app | Use Email + Password, Username, or Phone |

---

## Features

- **AI Drama / Short Drama / Minis Ad Removal:**
  - Blocks Minis / AI Drama interstitial frequency-cap gates (`AD_DISPLAY_COUNT_REACHED`)
  - Disables VEPlayer episode-switch interstitial ad flags
  - Blocks Drama Blocking ads & Series realtime ad requests (`ShortDramaRealtimeAdRequester`, `SeriesInnerFeedViewModel`, `DramaBlockingAdServiceImpl`, `SeriesAdServiceImpl`)
- **Feed & Launch Ad Removal:**
  - Filters sponsored ads (`isAd()` / `AwemeRawAd`) out of `FeedItemList.getItems()`
  - Disables Splash / TopView launch ads & preloaders
- **Organic Content Preserved:**
  - Organic AI Drama / Short Drama videos still appear normally on your FYP
  - Optional user-initiated rewarded video ads (`minis.rewardedVideoAdShow`) are kept intact so episode unlocks don't break
- **Update-Resilient Dynamic Scanning:**
  - Both the LSPosed module and Non-Rooted patcher use bytecode/string fingerprinting instead of hardcoded obfuscated class names, surviving routine TikTok updates automatically
- **Play Store Split-APK Support (Non-Rooted):**
  - Reads installed `base.apk` + `split_config.*.apk` directly from Play Store TikTok, patches DEX bytecode in-place (~15 s, low RAM), re-signs with embedded Google `apksig` (v1 + v2 + v3, 16 KB page-aligned), and installs the complete multi-APK session via Android's `PackageInstaller`

---

## Installation

Download the latest APKs from the **[Releases](../../releases)** page.

### Option A: Rooted (KernelSU / Magisk + LSPosed) — Recommended
1. Install **`TikTok-NoAds-LSPosed.apk`**.
2. Open **LSPosed Manager** -> **Modules** -> enable **TikTok NoAds**.
3. Check **TikTok** (`com.ss.android.ugc.trill` or `com.zhiliaoapp.musically`) in the module scope.
4. Force-stop and reopen TikTok.
5. Whenever TikTok updates on Google Play, just update normally — the module dynamically re-scans and hooks the new version on launch.

### Option B: Non-Rooted (Play Store TikTok or APKMirror)
1. Install **`TikTok-NoAds-Patcher.apk`** (allow **Install unknown apps** when prompted).
2. Open **TikTok NoAds Patcher**:
   - Tap **Patch Installed TikTok (Play Store)** to patch your installed Play Store TikTok (including Split APKs), **or**
   - Tap **Select Downloaded APK / APKM / APKS** to patch a file from APKMirror.
3. Wait for patching & signing to complete (~15–30 seconds).
4. **First time only:** Tap **Step 1: Uninstall Official TikTok** (required once because Android blocks signature changes), then tap **Install Patched TikTok**.
   - **Future updates:** Patching newer APK/APKM/APKS bundles signs with the same key and updates in-place without losing your login or data.

> **Login Note (Non-Rooted):** Because non-rooted patching re-signs TikTok, **"Continue with Google"** OAuth fails Google's package signature check. Sign in using **Email + Password**, **Username**, or **Phone** instead (you can still use your Gmail address via email login).

---

## Building from Source

### Requirements
- **JDK 11+** (`java`, `javac`, `keytool`)
- **Android SDK** with `platforms/android-35` (or newer) and `build-tools` (`aapt2`, `d8.jar`, `zipalign`, `apksigner.jar`)
- **Python 3.8+**

### Build Commands
```bash
# Build both APKs into dist/
python3 scripts/build.py

# Build only the LSPosed module or only the Non-Rooted Patcher
python3 scripts/build.py --only lsposed
python3 scripts/build.py --only patcher
```

Outputs:
- `dist/TikTok-NoAds-LSPosed.apk`
- `dist/TikTok-NoAds-Patcher.apk`

---

## Project Structure

```text
tiktok-noads/
├── lsposed-module/          # Rooted KernelSU + LSPosed runtime hook module
│   ├── AndroidManifest.xml
│   ├── assets/xposed_init
│   ├── res/
│   ├── src/com/noads/tiktok/lsposed/
│   └── xposed_stubs/        # Compile-only Xposed API stubs
├── patcher-app/             # Non-rooted on-device APK & Split-APK auto-patcher
│   ├── AndroidManifest.xml
│   ├── res/
│   └── src/com/noads/tiktok/patcher/
├── scripts/
│   └── build.py             # Cross-platform build script (Windows/macOS/Linux)
└── .github/workflows/
    └── build-and-release.yml # GitHub Actions CI & automated Releases
```

---

## Disclaimer

This repository contains **only** original open-source tooling and contains **no** proprietary TikTok binaries or copyrighted assets. Provided for educational and personal use only.
