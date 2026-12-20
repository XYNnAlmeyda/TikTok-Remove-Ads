package com.noads.tiktok.lsposed;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {

    // Hooked by TikTokNoAdsModule when active in LSPosed
    public static boolean isModuleActive() {
        return false;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.parseColor("#0E0E14"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        root.setPadding(pad, dp(42), pad, dp(32));

        // Title
        TextView title = new TextView(this);
        title.setText("TikTok NoAds");
        title.setTextColor(Color.WHITE);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("LSPosed / KernelSU Runtime Ad Blocker");
        subtitle.setTextColor(Color.parseColor("#9A9AB0"));
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        subtitle.setPadding(0, dp(4), 0, dp(18));
        root.addView(subtitle);

        // Status Card
        boolean active = isModuleActive();
        LinearLayout statusCard = makeCard(active ? "#123026" : "#331720", active ? "#25F4EE" : "#FE2C55");
        TextView statusTitle = new TextView(this);
        statusTitle.setText(active ? "Module Active in LSPosed" : "Module Not Active Yet");
        statusTitle.setTextColor(active ? Color.parseColor("#25F4EE") : Color.parseColor("#FE2C55"));
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        statusTitle.setTypeface(Typeface.DEFAULT_BOLD);
        statusCard.addView(statusTitle);

        TextView statusDesc = new TextView(this);
        statusDesc.setText(active
            ? "Hooks are active. Official Play Store TikTok updates will automatically re-resolve hooks on first launch."
            : "Open LSPosed Manager -> Modules -> TikTok NoAds -> Enable -> Check TikTok -> Force Stop & reopen TikTok.");
        statusDesc.setTextColor(Color.parseColor("#D8D8E6"));
        statusDesc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusDesc.setPadding(0, dp(6), 0, 0);
        statusCard.addView(statusDesc);
        root.addView(statusCard);

        addSpacer(root, 16);

        // Active Ad-Blocking Engines
        LinearLayout enginesCard = makeCard("#181822", "#2C2C3D");
        TextView engHeader = new TextView(this);
        engHeader.setText("Protected Ad Surfaces");
        engHeader.setTextColor(Color.WHITE);
        engHeader.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        engHeader.setTypeface(Typeface.DEFAULT_BOLD);
        engHeader.setPadding(0, 0, 0, dp(10));
        enginesCard.addView(engHeader);

        addBullet(enginesCard, "AI Drama & TikTok Minis Interstitials",
            "Blocks episode-switch and general interstitial ads dynamically while preserving optional rewarded episode unlocks.");
        addBullet(enginesCard, "Native Mini Drama / Short Drama / Series",
            "Blocks realtime inner-feed ads, server-bundled drama feed ads, play-next ads, and swipe-lock blocking countdown ads.");
        addBullet(enginesCard, "Main Feed & AI Theater (Cameo)",
            "Strips sponsored posts, soft ads, promoted AI drama videos, and live splash ads from FYP, Following, Friends, and AI Theater.");
        addBullet(enginesCard, "Cold/Warm-Start Splash & TopView",
            "Disables startup splash ads and TopView preload tasks.");
        root.addView(enginesCard);

        addSpacer(root, 16);

        // Setup & Updates Card
        LinearLayout setupCard = makeCard("#181822", "#2C2C3D");
        TextView setupHeader = new TextView(this);
        setupHeader.setText("KernelSU + LSPosed Setup");
        setupHeader.setTextColor(Color.WHITE);
        setupHeader.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        setupHeader.setTypeface(Typeface.DEFAULT_BOLD);
        setupHeader.setPadding(0, 0, 0, dp(8));
        setupCard.addView(setupHeader);

        TextView steps = new TextView(this);
        steps.setText(
            "1. Install official TikTok (Play Store or APKMirror).\n"
            + "2. Open LSPosed Manager -> Modules -> TikTok NoAds.\n"
            + "3. Toggle ON and select TikTok (com.ss.android.ugc.trill or com.zhiliaoapp.musically).\n"
            + "4. Force Stop TikTok and reopen it.\n\n"
            + "Future Updates: Just update TikTok normally from Play Store. "
            + "Hooks are automatically re-fingerprinted and cached on the first launch after each update."
        );
        steps.setTextColor(Color.parseColor("#C2C2D4"));
        steps.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        steps.setLineSpacing(dp(3), 1.0f);
        setupCard.addView(steps);
        root.addView(setupCard);

        scroll.addView(root);
        setContentView(scroll);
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

    private void addBullet(LinearLayout parent, String head, String body) {
        TextView h = new TextView(this);
        h.setText("\u2022 " + head);
        h.setTextColor(Color.parseColor("#25F4EE"));
        h.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        h.setTypeface(Typeface.DEFAULT_BOLD);
        h.setPadding(0, dp(6), 0, dp(2));
        parent.addView(h);

        TextView b = new TextView(this);
        b.setText(body);
        b.setTextColor(Color.parseColor("#B8B8CC"));
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        b.setPadding(dp(12), 0, 0, dp(6));
        parent.addView(b);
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
