package com.noads.tiktok.patcher;

import com.android.apksig.ApkSigner;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Full end-to-end APK & Split-APK (Play Store AAB / .apks / .apkm / .xapk) patch + align + v1/v2/v3 sign pipeline.
 */
public final class ApkPatchPipeline {

    public interface Callback {
        void onLog(String line);
        void onProgress(int percent, String stage);
    }

    public static final class SigningMaterial {
        public final PrivateKey privateKey;
        public final List<X509Certificate> certs;

        public SigningMaterial(PrivateKey key, List<X509Certificate> certs) {
            this.privateKey = key;
            this.certs = certs;
        }
    }

    public static SigningMaterial loadKeystore(InputStream ksStream, String password, String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        char[] pw = password.toCharArray();
        ks.load(ksStream, pw);
        PrivateKey key = (PrivateKey) ks.getKey(alias, pw);
        Certificate[] chain = ks.getCertificateChain(alias);
        if (key == null || chain == null || chain.length == 0) {
            throw new IllegalStateException("Key/cert missing in keystore for alias " + alias);
        }
        List<X509Certificate> certs = new ArrayList<>(chain.length);
        for (Certificate c : chain) certs.add((X509Certificate) c);
        return new SigningMaterial(key, certs);
    }

    /**
     * Patches and signs one or more APKs (single APK or Play Store split APK set).
     * Returns the list of signed, aligned output APKs in outDir.
     */
    public static List<File> patchAndSignApks(
        List<File> inputApks,
        File workDir,
        File outDir,
        SigningMaterial signing,
        Callback cb
    ) throws Exception {
        if (!workDir.exists()) workDir.mkdirs();
        if (!outDir.exists()) outDir.mkdirs();

        // Clean previous outputs in outDir
        File[] old = outDir.listFiles();
        if (old != null) {
            for (File f : old) {
                if (f.getName().endsWith(".apk")) f.delete();
            }
        }

        List<File> signedOutputs = new ArrayList<>();
        int totalApks = inputApks.size();
        int totalPatchesApplied = 0;

        for (int i = 0; i < totalApks; i++) {
            File inApk = inputApks.get(i);
            String baseName = inApk.getName();
            if (!baseName.endsWith(".apk")) baseName = "split_" + i + ".apk";
            File unsignedTmp = new File(workDir, "unsigned_" + i + ".apk");
            File signedOut = new File(outDir, totalApks == 1 ? "TikTok_NoAds_patched.apk" : baseName);

            int basePct = (i * 100) / totalApks;
            int spanPct = Math.max(1, 100 / totalApks);

            if (cb != null) {
                cb.onLog("Processing [" + (i + 1) + "/" + totalApks + "] " + baseName
                    + " (" + (inApk.length() / (1024 * 1024)) + " MB)");
            }

            final int[] dexPatchedCount = { 0 };
            final int[] patchHits = { 0 };

            // Repack & patch any DEX files inside this APK (for splits without DEX, raw-copies in milliseconds!)
            boolean hasDex = apkContainsDex(inApk);
            File signInput;
            if (hasDex) {
                RawZipRepacker.repack(
                    inApk,
                    unsignedTmp,
                    (dexName, dexBytes) -> {
                        List<String> hits = DexBinaryPatcher.patchInPlace(dexBytes);
                        if (!hits.isEmpty()) {
                            dexPatchedCount[0]++;
                            patchHits[0] += hits.size();
                            if (cb != null) {
                                for (String h : hits) cb.onLog("  [" + dexName + "] " + h);
                            }
                            return dexBytes;
                        }
                        return null;
                    },
                    (done, total, msg) -> {
                        if (cb != null) {
                            int pct = basePct + (int) ((done * 0.70 / Math.max(1, total)) * spanPct);
                            cb.onProgress(Math.min(99, pct), msg);
                        }
                    }
                );
                signInput = unsignedTmp;
                totalPatchesApplied += patchHits[0];
            } else {
                // Non-DEX split (native libs / density / language resources): sign directly with apksig
                signInput = inApk;
                if (cb != null) {
                    cb.onProgress(Math.min(99, basePct + (int) (0.5 * spanPct)), "Re-signing split " + baseName);
                }
            }

            if (cb != null) {
                cb.onProgress(Math.min(99, basePct + (int) (0.75 * spanPct)), "Aligning & signing " + baseName + " (v1+v2+v3)...");
            }

            signApkWithApksig(signInput, signedOut, signing);
            if (unsignedTmp.exists()) unsignedTmp.delete();
            signedOutputs.add(signedOut);

            if (cb != null) {
                cb.onLog("  Signed -> " + signedOut.getName() + " (" + (signedOut.length() / (1024 * 1024)) + " MB)");
            }
        }

        if (cb != null) {
            cb.onProgress(100, "Done! Applied " + totalPatchesApplied + " ad-removal patches across " + totalApks + " APK(s).");
            cb.onLog("ALL DONE: " + totalPatchesApplied + " patch hooks applied.");
        }
        return signedOutputs;
    }

    /**
     * Unpacks a .apks / .apkm / .xapk bundle into individual .apk files inside workDir.
     */
    public static List<File> extractBundleIfNeeded(File inputFile, File workDir, Callback cb) throws IOException {
        try (ZipFile zf = new ZipFile(inputFile)) {
            // Check if this is a normal standalone APK (has AndroidManifest.xml at root)
            if (zf.getEntry("AndroidManifest.xml") != null) {
                return Collections.singletonList(inputFile);
            }
            // Otherwise look for nested *.apk entries (.apks, .apkm, .xapk)
            List<File> extracted = new ArrayList<>();
            File bundleDir = new File(workDir, "bundle_apks");
            if (!bundleDir.exists()) bundleDir.mkdirs();
            Enumeration<? extends ZipEntry> en = zf.entries();
            byte[] buf = new byte[131072];
            while (en.hasMoreElements()) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !name.toLowerCase().endsWith(".apk")) continue;
                String shortName = new File(name).getName();
                File out = new File(bundleDir, shortName);
                if (cb != null) cb.onLog("Extracting split from bundle: " + shortName);
                try (InputStream is = zf.getInputStream(ze); FileOutputStream fos = new FileOutputStream(out)) {
                    int n;
                    while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                }
                extracted.add(out);
            }
            if (extracted.isEmpty()) {
                throw new IOException("File is neither a valid APK nor a split APK bundle (.apks/.apkm/.xapk)");
            }
            return extracted;
        }
    }

    private static boolean apkContainsDex(File apk) {
        try (ZipFile zf = new ZipFile(apk)) {
            return zf.getEntry("classes.dex") != null;
        } catch (IOException e) {
            return false;
        }
    }

    private static void signApkWithApksig(File inApk, File outApk, SigningMaterial signing) throws Exception {
        if (outApk.exists()) outApk.delete();
        ApkSigner.SignerConfig signerConfig =
            new ApkSigner.SignerConfig.Builder("TIKTOK_NOADS", signing.privateKey, signing.certs).build();
        ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(signerConfig))
            .setInputApk(inApk)
            .setOutputApk(outApk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .setV4SigningEnabled(false)
            .setAlignmentPreserved(false)
            .setLibraryPageAlignmentBytes(16384)
            .setCreatedBy("TikTok NoAds Patcher")
            .build();
        signer.sign();
    }

    // Standalone CLI verification entry point for testing on PC
    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("Usage: ApkPatchPipeline <inApk> <outDir> <keystore.jks> <workDir>");
            System.exit(1);
        }
        File inApk = new File(args[0]);
        File outDir = new File(args[1]);
        File ksFile = new File(args[2]);
        File workDir = new File(args[3]);
        long t0 = System.currentTimeMillis();
        SigningMaterial sm;
        try (FileInputStream fis = new FileInputStream(ksFile)) {
            sm = loadKeystore(fis, "noads123456", "tiktok_noads");
        }
        List<File> inputs = extractBundleIfNeeded(inApk, workDir, null);
        List<File> outs = patchAndSignApks(inputs, workDir, outDir, sm, new Callback() {
            @Override public void onLog(String line) { System.out.println(line); }
            @Override public void onProgress(int pct, String stage) {}
        });
        System.out.println("Completed in " + (System.currentTimeMillis() - t0) + " ms -> " + outs);
    }
}
