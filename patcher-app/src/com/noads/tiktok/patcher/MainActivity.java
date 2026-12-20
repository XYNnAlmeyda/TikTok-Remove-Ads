package com.noads.tiktok.patcher;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends Activity {

    private static final int REQ_PICK_APK = 1001;
    private static final String ACTION_INSTALL_COMPLETE = "com.noads.tiktok.patcher.INSTALL_COMPLETE";
    private static final String[] TIKTOK_PKGS = { "com.ss.android.ugc.trill", "com.zhiliaoapp.musically" };
    private static final String KS_ASSET = "noads_release.jks";
    private static final String KS_PASS = "noads123456";
    private static final String KS_ALIAS = "tiktok_noads";

    private TextView tvInstalledInfo;
    private TextView tvStage;
    private TextView tvLog;
    private ScrollView logScroll;
    private ProgressBar progressBar;
    private Button btnPatchInstalled;
    private Button btnPickFile;
    private Button btnUninstallOrig;
    private Button btnInstallPatched;
    private Button btnSaveDownloads;

    private volatile boolean busy = false;
    private String detectedPkg = null;
    private List<File> lastPatchedApks = new ArrayList<>();
    private String lastPatchedPkg = null;

    private final BroadcastReceiver installReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(confirm);
                }
            } else if (status == PackageInstaller.STATUS_SUCCESS) {
                appendLog("Install succeeded! TikTok NoAds is ready.");
                Toast.makeText(MainActivity.this, "TikTok NoAds installed!", Toast.LENGTH_LONG).show();
                refreshInstalledTikTok();
            } else if (status == PackageInstaller.STATUS_FAILURE_CONFLICT) {
                appendLog("Signature conflict: uninstall official TikTok first (button above), then tap Install again.");
                btnUninstallOrig.setVisibility(View.VISIBLE);
                Toast.makeText(MainActivity.this, "Uninstall official TikTok first, then tap Install.", Toast.LENGTH_LONG).show();
            } else {
                appendLog("Install status=" + status + " (" + msg + ")");
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        IntentFilter filter = new IntentFilter(ACTION_INSTALL_COMPLETE);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(installReceiver, filter);
        }
        refreshInstalledTikTok();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshInstalledTikTok();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        try { unregisterReceiver(installReceiver); } catch (Throwable ignored) {}
    }

    private void buildUi() {
        ScrollView outer = new ScrollView(this);
        outer.setBackgroundColor(Color.parseColor("#0E0E14"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        root.setPadding(pad, dp(40), pad, dp(32));

        TextView title = new TextView(this);
        title.setText("TikTok NoAds Patcher");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 25);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Non-Rooted On-Device Patcher (Play Store & APKMirror)");
        sub.setTextColor(Color.parseColor("#9A9AB0"));
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        sub.setPadding(0, dp(4), 0, dp(16));
        root.addView(sub);

        // Installed TikTok card
        LinearLayout cardInstalled = makeCard("#181822", "#2C2C3D");
        TextView h1 = new TextView(this);
        h1.setText("Play Store / Installed TikTok");
        h1.setTextColor(Color.WHITE);
        h1.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        h1.setTypeface(Typeface.DEFAULT_BOLD);
        cardInstalled.addView(h1);

        tvInstalledInfo = new TextView(this);
        tvInstalledInfo.setTextColor(Color.parseColor("#C2C2D4"));
        tvInstalledInfo.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvInstalledInfo.setPadding(0, dp(6), 0, dp(12));
        cardInstalled.addView(tvInstalledInfo);

        btnPatchInstalled = makeButton("Patch Installed TikTok (Play Store)", "#FE2C55", Color.WHITE);
        btnPatchInstalled.setOnClickListener(v -> startPatchInstalled());
        cardInstalled.addView(btnPatchInstalled);

        addSpacer(cardInstalled, 10);

        btnPickFile = makeButton("Select Downloaded APK / APKM / APKS", "#232334", Color.parseColor("#25F4EE"));
        btnPickFile.setOnClickListener(v -> pickApkFile());
        cardInstalled.addView(btnPickFile);
        root.addView(cardInstalled);

        addSpacer(root, 14);

        // Progress & Actions card
        LinearLayout cardProg = makeCard("#181822", "#2C2C3D");
        tvStage = new TextView(this);
        tvStage.setText("Ready. Blocks AI Drama/Minis interstitials, Mini Drama/Series ads, Feed ads & Splash/TopView ads.");
        tvStage.setTextColor(Color.parseColor("#D8D8E6"));
        tvStage.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        cardProg.addView(tvStage);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(8));
        pbLp.topMargin = dp(10);
        pbLp.bottomMargin = dp(12);
        progressBar.setLayoutParams(pbLp);
        cardProg.addView(progressBar);

        btnUninstallOrig = makeButton("Step 1: Uninstall Official TikTok (Signature Change)", "#4A232D", Color.parseColor("#FF8AA0"));
        btnUninstallOrig.setVisibility(View.GONE);
        btnUninstallOrig.setOnClickListener(v -> uninstallOriginalTikTok());
        cardProg.addView(btnUninstallOrig);

        addSpacer(cardProg, 8);

        btnInstallPatched = makeButton("Install Patched TikTok", "#14423A", Color.parseColor("#25F4EE"));
        btnInstallPatched.setVisibility(View.GONE);
        btnInstallPatched.setOnClickListener(v -> installPatchedApks());
        cardProg.addView(btnInstallPatched);

        addSpacer(cardProg, 8);

        btnSaveDownloads = makeButton("Save Single APK to Downloads", "#232334", Color.WHITE);
        btnSaveDownloads.setVisibility(View.GONE);
        btnSaveDownloads.setOnClickListener(v -> saveSingleApkToDownloads());
        cardProg.addView(btnSaveDownloads);

        root.addView(cardProg);

        addSpacer(root, 14);

        // Log console
        LinearLayout cardLog = makeCard("#12121A", "#252536");
        TextView logHdr = new TextView(this);
        logHdr.setText("Patch Log");
        logHdr.setTextColor(Color.parseColor("#9A9AB0"));
        logHdr.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        logHdr.setTypeface(Typeface.DEFAULT_BOLD);
        logHdr.setPadding(0, 0, 0, dp(6));
        cardLog.addView(logHdr);

        logScroll = new ScrollView(this);
        LinearLayout.LayoutParams lsLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(220));
        logScroll.setLayoutParams(lsLp);

        tvLog = new TextView(this);
        tvLog.setTextColor(Color.parseColor("#AEECE8"));
        tvLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setText("Waiting for input...\n");
        logScroll.addView(tvLog);
        cardLog.addView(logScroll);
        root.addView(cardLog);

        outer.addView(root);
        setContentView(outer);
    }

    private void refreshInstalledTikTok() {
        PackageManager pm = getPackageManager();
        detectedPkg = null;
        for (String pkg : TIKTOK_PKGS) {
            try {
                PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                ApplicationInfo ai = pi.applicationInfo;
                detectedPkg = pkg;
                int splits = (ai.splitSourceDirs != null) ? ai.splitSourceDirs.length : 0;
                boolean sameKey = isSignedWithOurKey(pi);
                String status = sameKey
                    ? "Signed with NoAds key (in-place updates supported!)"
                    : "Official signature (Play Store / APKMirror)";
                tvInstalledInfo.setText(
                    "Detected: " + pkg + " v" + pi.versionName + "\n"
                    + "APK layout: base.apk" + (splits > 0 ? " + " + splits + " Play Store splits" : " (standalone)") + "\n"
                    + status
                );
                btnPatchInstalled.setEnabled(!busy);
                btnPatchInstalled.setAlpha(busy ? 0.5f : 1.0f);
                if (!lastPatchedApks.isEmpty()) {
                    btnUninstallOrig.setVisibility(sameKey ? View.GONE : View.VISIBLE);
                }
                return;
            } catch (Throwable ignored) {
            }
        }
        tvInstalledInfo.setText("TikTok is not currently installed.\nInstall from Play Store first, or pick a downloaded APK/APKM/APKS below.");
        btnPatchInstalled.setEnabled(false);
        btnPatchInstalled.setAlpha(0.45f);
        btnUninstallOrig.setVisibility(View.GONE);
    }

    private boolean isSignedWithOurKey(PackageInfo pi) {
        try {
            if (pi.signatures == null || pi.signatures.length == 0) return false;
            String installedSha = sha256Hex(pi.signatures[0].toByteArray());
            try (InputStream is = getAssets().open(KS_ASSET)) {
                ApkPatchPipeline.SigningMaterial sm = ApkPatchPipeline.loadKeystore(is, KS_PASS, KS_ALIAS);
                String ourSha = sha256Hex(sm.certs.get(0).getEncoded());
                return ourSha.equalsIgnoreCase(installedSha);
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void startPatchInstalled() {
        if (busy || detectedPkg == null) return;
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(detectedPkg, 0);
            List<File> files = new ArrayList<>();
            files.add(new File(ai.sourceDir));
            if (ai.splitSourceDirs != null) {
                for (String s : ai.splitSourceDirs) {
                    if (s != null) files.add(new File(s));
                }
            }
            lastPatchedPkg = detectedPkg;
            runPatchAsync(files, null);
        } catch (Throwable t) {
            appendLog("ERROR: " + t.getMessage());
        }
    }

    private void pickApkFile() {
        if (busy) return;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, REQ_PICK_APK);
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_PICK_APK && res == RESULT_OK && data != null && data.getData() != null) {
            lastPatchedPkg = detectedPkg;
            runPatchAsync(null, data.getData());
        }
    }

    private void runPatchAsync(final List<File> directApks, final Uri pickedUri) {
        busy = true;
        lastPatchedApks.clear();
        btnPatchInstalled.setEnabled(false);
        btnPickFile.setEnabled(false);
        btnInstallPatched.setVisibility(View.GONE);
        btnUninstallOrig.setVisibility(View.GONE);
        btnSaveDownloads.setVisibility(View.GONE);
        progressBar.setProgress(0);
        tvLog.setText("");

        new Thread(() -> {
            File workDir = new File(getCacheDir(), "patch_work");
            deleteRecursive(workDir);
            workDir.mkdirs();

            File outDir = getExternalFilesDir(null);
            if (outDir == null) outDir = getFilesDir();
            outDir = new File(outDir, "patched_out");

            try {
                ApkPatchPipeline.Callback cb = new ApkPatchPipeline.Callback() {
                    @Override public void onLog(String line) { appendLog(line); }
                    @Override public void onProgress(int pct, String stage) {
                        runOnUiThread(() -> {
                            progressBar.setProgress(pct);
                            tvStage.setText(stage);
                        });
                    }
                };

                List<File> inputs;
                if (directApks != null) {
                    inputs = directApks;
                    appendLog("Reading installed Play Store TikTok (" + inputs.size() + " APK file(s))...");
                } else {
                    cb.onProgress(2, "Copying selected file to workspace...");
                    File copied = new File(workDir, "input_selected.apk");
                    try (InputStream is = getContentResolver().openInputStream(pickedUri);
                         FileOutputStream fos = new FileOutputStream(copied)) {
                        if (is == null) throw new Exception("Cannot open selected file");
                        byte[] buf = new byte[131072];
                        int n;
                        while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                    }
                    inputs = ApkPatchPipeline.extractBundleIfNeeded(copied, workDir, cb);
                }

                ApkPatchPipeline.SigningMaterial sm;
                try (InputStream ks = getAssets().open(KS_ASSET)) {
                    sm = ApkPatchPipeline.loadKeystore(ks, KS_PASS, KS_ALIAS);
                }

                List<File> outputs = ApkPatchPipeline.patchAndSignApks(inputs, workDir, outDir, sm, cb);
                lastPatchedApks = outputs;

                runOnUiThread(() -> {
                    busy = false;
                    btnPickFile.setEnabled(true);
                    btnInstallPatched.setVisibility(View.VISIBLE);
                    btnInstallPatched.setText(outputs.size() > 1
                        ? "Install Patched TikTok (" + outputs.size() + " Split APKs)"
                        : "Install Patched TikTok APK");
                    if (outputs.size() == 1) {
                        btnSaveDownloads.setVisibility(View.VISIBLE);
                    }
                    refreshInstalledTikTok();
                });
            } catch (Throwable t) {
                appendLog("ERROR: " + t.getClass().getSimpleName() + ": " + t.getMessage());
                runOnUiThread(() -> {
                    busy = false;
                    btnPickFile.setEnabled(true);
                    tvStage.setText("Failed: " + t.getMessage());
                    refreshInstalledTikTok();
                });
            } finally {
                deleteRecursive(workDir);
            }
        }).start();
    }

    private void uninstallOriginalTikTok() {
        String pkg = detectedPkg != null ? detectedPkg : lastPatchedPkg;
        if (pkg == null) return;
        Intent i = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg));
        startActivity(i);
    }

    private void installPatchedApks() {
        if (lastPatchedApks.isEmpty()) return;
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            Toast.makeText(this, "Allow 'Install unknown apps' for TikTok NoAds Patcher, then tap Install again.", Toast.LENGTH_LONG).show();
            startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName())));
            return;
        }

        // Always use PackageInstaller.Session so BOTH single APKs and Play Store Split APK sets install cleanly!
        appendLog("Starting Android PackageInstaller session (" + lastPatchedApks.size() + " APK(s))...");
        new Thread(() -> {
            PackageInstaller.Session session = null;
            try {
                PackageInstaller pi = getPackageManager().getPackageInstaller();
                PackageInstaller.SessionParams params =
                    new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
                int sessionId = pi.createSession(params);
                session = pi.openSession(sessionId);

                byte[] buf = new byte[131072];
                for (File apk : lastPatchedApks) {
                    try (FileInputStream fis = new FileInputStream(apk);
                         OutputStream os = session.openWrite(apk.getName(), 0, apk.length())) {
                        int n;
                        while ((n = fis.read(buf)) != -1) os.write(buf, 0, n);
                        session.fsync(os);
                    }
                }

                Intent callbackIntent = new Intent(ACTION_INSTALL_COMPLETE);
                callbackIntent.setPackage(getPackageName());
                int flags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
                PendingIntent pending = PendingIntent.getBroadcast(this, sessionId, callbackIntent, flags);
                session.commit(pending.getIntentSender());
                session.close();
                session = null;
            } catch (Throwable t) {
                if (session != null) {
                    try { session.abandon(); } catch (Throwable ignored) {}
                }
                appendLog("Installer error: " + t.getMessage());
            }
        }).start();
    }

    private void saveSingleApkToDownloads() {
        if (lastPatchedApks.size() != 1) return;
        File src = lastPatchedApks.get(0);
        new Thread(() -> {
            try {
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues cv = new ContentValues();
                    cv.put(MediaStore.Downloads.DISPLAY_NAME, "TikTok_NoAds_patched.apk");
                    cv.put(MediaStore.Downloads.MIME_TYPE, "application/vnd.android.package-archive");
                    cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                    if (uri == null) throw new Exception("MediaStore insert failed");
                    try (FileInputStream fis = new FileInputStream(src);
                         OutputStream os = getContentResolver().openOutputStream(uri)) {
                        byte[] buf = new byte[131072];
                        int n;
                        while ((n = fis.read(buf)) != -1) os.write(buf, 0, n);
                    }
                    appendLog("Saved to Downloads/TikTok_NoAds_patched.apk");
                } else {
                    File dst = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "TikTok_NoAds_patched.apk");
                    try (FileInputStream fis = new FileInputStream(src);
                         FileOutputStream fos = new FileOutputStream(dst)) {
                        byte[] buf = new byte[131072];
                        int n;
                        while ((n = fis.read(buf)) != -1) fos.write(buf, 0, n);
                    }
                    appendLog("Saved to " + dst.getAbsolutePath());
                }
                runOnUiThread(() -> Toast.makeText(this, "Saved to Downloads!", Toast.LENGTH_SHORT).show());
            } catch (Throwable t) {
                appendLog("Save error: " + t.getMessage());
            }
        }).start();
    }

    private void appendLog(String line) {
        runOnUiThread(() -> {
            tvLog.append(line + "\n");
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRecursive(k);
        }
        f.delete();
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    private LinearLayout makeCard(String bgHex, String borderHex) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        int p = dp(16);
        card.setPadding(p, p, p, p);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(bgHex));
        bg.setCornerRadius(dp(14));
        bg.setStroke(dp(1), Color.parseColor(borderHex));
        card.setBackground(bg);
        return card;
    }

    private Button makeButton(String text, String bgHex, int textColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(textColor);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(bgHex));
        bg.setCornerRadius(dp(10));
        b.setBackground(bg);
        return b;
    }

    private void addSpacer(LinearLayout parent, int heightDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(heightDp)));
        parent.addView(v);
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
