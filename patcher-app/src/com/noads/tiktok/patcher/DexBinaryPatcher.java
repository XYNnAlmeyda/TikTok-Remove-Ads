package com.noads.tiktok.patcher;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.Adler32;

/**
 * Pure-Java in-place DEX binary patcher.
 *
 * Patches TikTok ad hooks directly inside existing code_items without shifting
 * any DEX file offsets or rebuilding string/type/method tables, keeping peak RAM
 * under ~15 MB per DEX and running in milliseconds on Android devices.
 *
 * Uses dynamic string/signature fingerprinting so rotated obfuscated class/method
 * names across future TikTok updates still match automatically.
 */
public final class DexBinaryPatcher {

    private static final String ANCHOR_MINIS_CFG = "minis_ve_player_episode_switch_interstitial_config";
    private static final String ANCHOR_MINIS_LOG = "isAdCanShow, adClosedCount:";
    private static final String ANCHOR_SERIES_AB = "mini_drama_ad_single_mode_client";
    private static final String ANCHOR_SERIES_LOG = "syncConf: enabled=";

    private static final String DESC_AWEME = "Lcom/ss/android/ugc/aweme/feed/model/Aweme;";
    private static final String DESC_FEED_ITEM_LIST = "Lcom/ss/android/ugc/aweme/feed/model/FeedItemList;";
    private static final String DESC_VEPLAYER_CFG = "Lcom/ss/android/ugc/aweme/minis/ads/VePlayerEpisodeSwitchInterstitialConfig;";
    private static final String DESC_REALTIME_REQ = "Lcom/ss/android/ugc/aweme/series/innerfeed/realtimead/ShortDramaRealtimeAdRequester;";
    private static final String DESC_SERIES_VM = "Lcom/ss/android/ugc/aweme/series/innerfeed/viewmodel/SeriesInnerFeedViewModel;";
    private static final String DESC_DRAMA_CONF = "Lcom/ss/android/ugc/aweme/model/DramaAdSingleModeConf;";
    private static final String DESC_BLOCK_SVC = "Lcom/ss/android/ugc/aweme/impl/DramaBlockingAdServiceImpl;";
    private static final String DESC_BLOCK_MODEL = "Lcom/ss/android/ugc/aweme/commercialize/model/DramaBlockingAdModel;";
    private static final String DESC_SERIES_AD_SVC = "Lcom/ss/android/ugc/aweme/minidrama/common/component/impl/SeriesAdServiceImpl;";
    private static final String DESC_SPLASH_SVC = "Lcom/bytedance/ies/ugc/aweme/commercialize/splash/core/SplashAdServiceImpl;";
    private static final String DESC_RT_SPLASH_TASK = "Lcom/bytedance/ies/ugc/aweme/commercialize/splash/topview/RealTimeSplashTask;";
    private static final String DESC_TV_PRELOAD_TASK = "Lcom/bytedance/ies/ugc/aweme/commercialize/splash/topview/TopViewPreloadTask;";

    private static final byte[] INSN_WIDTH = buildInsnWidthTable();

    private static byte[] buildInsnWidthTable() {
        byte[] w = new byte[256];
        for (int i = 0; i < 256; i++) w[i] = 1;
        int[] w2 = {
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23,
            0x29, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
            0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51,
            0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
            0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            0xe0, 0xe1, 0xe2, 0xfe, 0xff
        };
        for (int op : w2) w[op] = 2;
        int[] w3 = {
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
            0xfc, 0xfd
        };
        for (int op : w3) w[op] = 3;
        w[0xfa] = 4;
        w[0xfb] = 4;
        w[0x18] = 5;
        return w;
    }

    private final byte[] dex;
    private final int strSize, strOff;
    private final int typeSize, typeOff;
    private final int protoSize, protoOff;
    private final int fieldSize, fieldOff;
    private final int methodSize, methodOff;
    private final int classSize, classOff;
    private final List<String> applied = new ArrayList<>();

    private DexBinaryPatcher(byte[] dex) {
        this.dex = dex;
        this.strSize = u32(dex, 56);
        this.strOff = u32(dex, 60);
        this.typeSize = u32(dex, 64);
        this.typeOff = u32(dex, 68);
        this.protoSize = u32(dex, 72);
        this.protoOff = u32(dex, 76);
        this.fieldSize = u32(dex, 80);
        this.fieldOff = u32(dex, 84);
        this.methodSize = u32(dex, 88);
        this.methodOff = u32(dex, 92);
        this.classSize = u32(dex, 96);
        this.classOff = u32(dex, 100);
    }

    /**
     * Patches the given DEX byte array in-place if it contains any target ad hooks.
     * Returns the list of applied patch descriptions (empty if DEX was untouched).
     */
    public static List<String> patchInPlace(byte[] dex) {
        if (dex == null || dex.length < 112) return new ArrayList<>();
        if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') return new ArrayList<>();
        DexBinaryPatcher p = new DexBinaryPatcher(dex);
        p.runAllPatches();
        if (!p.applied.isEmpty()) {
            p.updateDexHeaderChecksums();
        }
        return p.applied;
    }

    private void runAllPatches() {
        patchMinisInterstitialGate();
        patchVePlayerConfig();
        patchShortDramaRealtimeAdRequester();
        patchSeriesInnerFeedViewModel();
        patchDramaBlockingAdModel();
        patchBlockingAdService(DESC_BLOCK_SVC, "DramaBlockingAdServiceImpl");
        patchBlockingAdService(DESC_SERIES_AD_SVC, "SeriesAdServiceImpl");
        patchFeedItemList();
        patchSplashAdService();
        patchSplashTask(DESC_RT_SPLASH_TASK, "RealTimeSplashTask");
        patchSplashTask(DESC_TV_PRELOAD_TASK, "TopViewPreloadTask");
    }

    // =========================================================================
    // 1. AI Drama / TikTok Minis Interstitial Frequency Gate (LX/15Cj;.LIZJ)
    // =========================================================================

    private void patchMinisInterstitialGate() {
        int sCfg = findStringIndex(ANCHOR_MINIS_CFG);
        if (sCfg < 0) return;
        int sLog = findStringIndex(ANCHOR_MINIS_LOG);
        if (sLog < 0) return;

        int reasonFieldIdx = findFieldByName("AD_DISPLAY_COUNT_REACHED");
        if (reasonFieldIdx < 0) return;
        int reasonTypeIdx = u16(dex, fieldOff + reasonFieldIdx * 8 + 2);

        int[] pos = new int[1];
        for (int i = 0; i < classSize; i++) {
            int base = classOff + i * 32;
            int classDataOff = u32(dex, base + 24);
            if (classDataOff == 0) continue;

            for (MethodEntry me : readClassMethods(classDataOff, pos)) {
                if ((me.access & 0x0008) == 0 || me.codeOff == 0) continue; // must be static
                if (!codeReferencesStrings(me.codeOff, sCfg, sLog)) continue;

                int protoIdx = u16(dex, methodOff + me.methodIdx * 8 + 2);
                int retTypeIdx = u32(dex, protoOff + protoIdx * 12 + 4);

                // Find 6-arg constructor on decision class: (Z, reasonTypeIdx, Z, Z, Z, *)V
                int ctorMethodIdx = findDecisionCtor(retTypeIdx, reasonTypeIdx);
                if (ctorMethodIdx < 0) continue;

                int regs = u16(dex, me.codeOff);
                int ins = u16(dex, me.codeOff + 2);
                int outs = u16(dex, me.codeOff + 4);
                int insnsSize = u32(dex, me.codeOff + 12);
                if (regs - ins < 7 || insnsSize < 13) continue;
                if (outs < 7) put16(dex, me.codeOff + 4, 7);

                int[] insns = {
                    0x0022, retTypeIdx,       // new-instance v0, DecisionCls
                    0x0112,                   // const/4 v1, 0
                    0x0262, reasonFieldIdx,   // sget-object v2, AD_DISPLAY_COUNT_REACHED
                    0x0312,                   // const/4 v3, 0
                    0x0412,                   // const/4 v4, 0
                    0x0512,                   // const/4 v5, 0
                    0x0612,                   // const/4 v6, 0
                    0x0776, ctorMethodIdx, 0, // invoke-direct/range {v0..v6}, <init>
                    0x0011                    // return-object v0
                };
                writeFullMethodReplacement(me.codeOff, insns);
                String clsDesc = getTypeDesc(u32(dex, base));
                String mName = getMethodName(me.methodIdx);
                applied.add("Minis/AI Drama interstitial gate blocked: " + clsDesc + "->" + mName);
                return;
            }
        }
    }

    private int findDecisionCtor(int decisionTypeIdx, int reasonTypeIdx) {
        int sInit = findStringIndex("<init>");
        int tBool = findTypeIndexByDesc("Z");
        if (sInit < 0 || tBool < 0) return -1;
        for (int i = 0; i < methodSize; i++) {
            int cIdx = u16(dex, methodOff + i * 8);
            if (cIdx != decisionTypeIdx) continue;
            int nIdx = u32(dex, methodOff + i * 8 + 4);
            if (nIdx != sInit) continue;
            int pIdx = u16(dex, methodOff + i * 8 + 2);
            int[] params = getProtoParams(pIdx);
            if (params.length == 6
                && params[0] == tBool
                && params[1] == reasonTypeIdx
                && params[2] == tBool
                && params[3] == tBool
                && params[4] == tBool) {
                return i;
            }
        }
        return -1;
    }

    // =========================================================================
    // 2. VePlayerEpisodeSwitchInterstitialConfig
    // =========================================================================

    private void patchVePlayerConfig() {
        int classDataOff = findClassDataOff(DESC_VEPLAYER_CFG);
        if (classDataOff == 0) return;

        int sEnabled = findStringIndex("enabled");
        int sMaxBypass = findStringIndex("maxCountBypassForFirstShow");
        int sCoolBypass = findStringIndex("cooldownBypassForFirstShow");

        int nopped = 0;
        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0 || !"<init>".equals(getMethodName(me.methodIdx))) continue;
            int insnsSize = u32(dex, me.codeOff + 12);
            int start = me.codeOff + 16;
            int pc = 0;
            while (pc < insnsSize) {
                int off = start + pc * 2;
                int unit0 = u16(dex, off);
                int op = unit0 & 0xFF;
                int step = instructionWidth(off, unit0, pc, insnsSize);
                if (op == 0x5c && pc + 2 <= insnsSize) { // iput-boolean
                    int fIdx = u16(dex, off + 2);
                    int fNameIdx = u32(dex, fieldOff + fIdx * 8 + 4);
                    if (fNameIdx == sEnabled || fNameIdx == sMaxBypass || fNameIdx == sCoolBypass) {
                        put16(dex, off, 0x0000);
                        put16(dex, off + 2, 0x0000);
                        nopped++;
                    }
                }
                pc += step;
            }
        }
        if (nopped > 0) {
            applied.add("VePlayerEpisodeSwitchInterstitialConfig: disabled " + nopped + " boolean flag writes");
        }
    }

    // =========================================================================
    // 3. ShortDramaRealtimeAdRequester.LIZ(Aweme)Z -> false
    // =========================================================================

    private void patchShortDramaRealtimeAdRequester() {
        int classDataOff = findClassDataOff(DESC_REALTIME_REQ);
        if (classDataOff == 0) return;
        int tAweme = findTypeIndexByDesc(DESC_AWEME);
        int tBool = findTypeIndexByDesc("Z");
        if (tAweme < 0 || tBool < 0) return;

        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0 || (me.access & 0x0008) == 0) continue;
            int pIdx = u16(dex, methodOff + me.methodIdx * 8 + 2);
            int retType = u32(dex, protoOff + pIdx * 12 + 4);
            int[] params = getProtoParams(pIdx);
            if (retType == tBool && params.length == 1 && params[0] == tAweme) {
                if (writeReturnFalse(me.codeOff)) {
                    applied.add("ShortDramaRealtimeAdRequester." + getMethodName(me.methodIdx) + " -> false");
                }
            }
        }
    }

    // =========================================================================
    // 4. SeriesInnerFeedViewModel.X53(uFu)V & uFu.<init>
    // =========================================================================

    private void patchSeriesInnerFeedViewModel() {
        int classDataOff = findClassDataOff(DESC_SERIES_VM);
        if (classDataOff == 0) return;

        int sAb = findStringIndex(ANCHOR_SERIES_AB);
        int sLog = findStringIndex(ANCHOR_SERIES_LOG);
        int anchor = sAb >= 0 ? sAb : sLog;
        if (anchor < 0) return;

        int tReq = findTypeIndexByDesc(DESC_REALTIME_REQ);
        int tConf = findTypeIndexByDesc(DESC_DRAMA_CONF);
        int uFuTypeIdx = -1;

        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0) continue;
            if (!codeReferencesStrings(me.codeOff, anchor, -1)) continue;

            // Extract field IDs from X53's existing bytecode
            int fReq = -1, fEnabled = -1, fConf = -1;
            int insnsSize = u32(dex, me.codeOff + 12);
            int start = me.codeOff + 16;
            int pc = 0;
            while (pc < insnsSize) {
                int off = start + pc * 2;
                int unit0 = u16(dex, off);
                int op = unit0 & 0xFF;
                int step = instructionWidth(off, unit0, pc, insnsSize);
                if (op == 0x54 && pc + 2 <= insnsSize && tReq >= 0) { // iget-object
                    int fIdx = u16(dex, off + 2);
                    if (u16(dex, fieldOff + fIdx * 8 + 2) == tReq) fReq = fIdx;
                } else if (op == 0x5c && pc + 2 <= insnsSize && tReq >= 0) { // iput-boolean
                    int fIdx = u16(dex, off + 2);
                    if (u16(dex, fieldOff + fIdx * 8) == tReq) fEnabled = fIdx;
                } else if (op == 0x5b && pc + 2 <= insnsSize && tReq >= 0) { // iput-object
                    int fIdx = u16(dex, off + 2);
                    if (u16(dex, fieldOff + fIdx * 8) == tReq && (tConf < 0 || u16(dex, fieldOff + fIdx * 8 + 2) == tConf)) {
                        fConf = fIdx;
                    }
                }
                pc += step;
            }

            int pIdx = u16(dex, methodOff + me.methodIdx * 8 + 2);
            int[] params = getProtoParams(pIdx);
            if (params.length == 1) uFuTypeIdx = params[0];

            int regs = u16(dex, me.codeOff);
            int ins = u16(dex, me.codeOff + 2);
            int p0 = regs - ins;
            if (fReq >= 0 && fEnabled >= 0 && fConf >= 0 && regs - ins >= 3 && insnsSize >= 12) {
                int[] insns;
                if (p0 < 16) {
                    insns = new int[] {
                        0x0054 | (p0 << 12), fReq,  // iget-object v0, p0, LLLILZJ
                        0x0112,                     // const/4 v1, 0
                        0x015c, fEnabled,           // iput-boolean v1, v0, LIZIZ
                        0x0212,                     // const/4 v2, 0
                        0x025b, fConf,              // iput-object v2, v0, LIZJ
                        0x000e                      // return-void
                    };
                } else {
                    insns = new int[] {
                        0x0008, p0,                 // move-object/from16 v0, p0
                        0x0054, fReq,               // iget-object v0, v0, LLLILZJ
                        0x0112,                     // const/4 v1, 0
                        0x015c, fEnabled,           // iput-boolean v1, v0, LIZIZ
                        0x0212,                     // const/4 v2, 0
                        0x025b, fConf,              // iput-object v2, v0, LIZJ
                        0x000e                      // return-void
                    };
                }
                writeFullMethodReplacement(me.codeOff, insns);
                applied.add("SeriesInnerFeedViewModel." + getMethodName(me.methodIdx) + " -> realtime ad disabled");
            }
            break;
        }

        // Also nop enableAd & dramaAdSingleModeConf writes in LX/0uFu;.<init>
        if (uFuTypeIdx >= 0) {
            int uFuDataOff = findClassDataOffByTypeIdx(uFuTypeIdx);
            if (uFuDataOff != 0) {
                int nopped = 0;
                for (MethodEntry me : readClassMethods(uFuDataOff, pos)) {
                    if (me.codeOff == 0 || !"<init>".equals(getMethodName(me.methodIdx))) continue;
                    int insnsSize = u32(dex, me.codeOff + 12);
                    int start = me.codeOff + 16;
                    int pc = 0;
                    while (pc < insnsSize) {
                        int off = start + pc * 2;
                        int unit0 = u16(dex, off);
                        int op = unit0 & 0xFF;
                        int step = instructionWidth(off, unit0, pc, insnsSize);
                        if (op == 0x5c && pc + 2 <= insnsSize) {
                            int fIdx = u16(dex, off + 2);
                            if (u16(dex, fieldOff + fIdx * 8) == uFuTypeIdx) {
                                put16(dex, off, 0x0000);
                                put16(dex, off + 2, 0x0000);
                                nopped++;
                            }
                        } else if (op == 0x5b && pc + 2 <= insnsSize && tConf >= 0) {
                            int fIdx = u16(dex, off + 2);
                            if (u16(dex, fieldOff + fIdx * 8) == uFuTypeIdx
                                && u16(dex, fieldOff + fIdx * 8 + 2) == tConf) {
                                put16(dex, off, 0x0000);
                                put16(dex, off + 2, 0x0000);
                                nopped++;
                            }
                        }
                        pc += step;
                    }
                }
                if (nopped > 0) {
                    applied.add(getTypeDesc(uFuTypeIdx) + ".<init>: cleared enableAd & dramaAdSingleModeConf (" + nopped + " writes)");
                }
            }
        }
    }

    // =========================================================================
    // 5. Drama Blocking Countdown Ads
    // =========================================================================

    private void patchDramaBlockingAdModel() {
        int classDataOff = findClassDataOff(DESC_BLOCK_MODEL);
        if (classDataOff == 0) return;
        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff != 0 && "isBlockType".equals(getMethodName(me.methodIdx))) {
                if (writeReturnFalse(me.codeOff)) {
                    applied.add("DramaBlockingAdModel.isBlockType -> false");
                }
            }
        }
    }

    private void patchBlockingAdService(String clsDesc, String label) {
        int classDataOff = findClassDataOff(clsDesc);
        if (classDataOff == 0) return;
        int tAweme = findTypeIndexByDesc(DESC_AWEME);
        int tBool = findTypeIndexByDesc("Z");
        int tVoid = findTypeIndexByDesc("V");
        if (tAweme < 0) return;

        int count = 0;
        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0 || (me.access & 0x0008) != 0) continue;
            int pIdx = u16(dex, methodOff + me.methodIdx * 8 + 2);
            int retType = u32(dex, protoOff + pIdx * 12 + 4);
            int[] params = getProtoParams(pIdx);
            if (params.length == 1 && params[0] == tAweme) {
                if (retType == tBool) {
                    if (writeReturnFalse(me.codeOff)) count++;
                } else if (retType != tVoid && isObjectType(retType)) {
                    if (writeReturnNull(me.codeOff)) count++;
                }
            }
        }
        if (count > 0) {
            applied.add(label + ": blocked " + count + " drama blocking ad methods");
        }
    }

    // =========================================================================
    // 6. Main Feed Ads (FeedItemList)
    // =========================================================================

    private void patchFeedItemList() {
        int classDataOff = findClassDataOff(DESC_FEED_ITEM_LIST);
        if (classDataOff == 0) return;

        int tFeedList = findTypeIndexByDesc(DESC_FEED_ITEM_LIST);
        int tAweme = findTypeIndexByDesc(DESC_AWEME);
        int fItems = findField(tFeedList, "items");
        int fLogPb = findField(tFeedList, "logPb");
        int mListIter = findMethodByDesc("Ljava/util/List;", "iterator", 0);
        int mItHasNext = findMethodByDesc("Ljava/util/Iterator;", "hasNext", 0);
        int mItNext = findMethodByDesc("Ljava/util/Iterator;", "next", 0);
        int mItRemove = findMethodByDesc("Ljava/util/Iterator;", "remove", 0);
        int mIsAd = findMethodByDesc(DESC_AWEME, "isAd", 0);
        int mRawAd = findMethodByDesc(DESC_AWEME, "getAwemeRawAd", 0);
        int mSetLogPb = findMethodByDesc(DESC_AWEME, "setLogPbBean", 1);

        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0) continue;
            String name = getMethodName(me.methodIdx);
            if ("getPreloadAds".equals(name)) {
                if (writeReturnNull(me.codeOff)) applied.add("FeedItemList.getPreloadAds -> null");
            } else if ("isHasAd".equals(name)) {
                if (writeReturnFalse(me.codeOff)) applied.add("FeedItemList.isHasAd -> false");
            } else if ("getItems".equals(name)
                && fItems >= 0 && tAweme >= 0
                && mListIter >= 0 && mItHasNext >= 0 && mItNext >= 0 && mItRemove >= 0
                && mIsAd >= 0 && mRawAd >= 0) {
                if (patchFeedItemListGetItems(me.codeOff, fItems, fLogPb, tAweme,
                    mListIter, mItHasNext, mItNext, mItRemove, mIsAd, mRawAd, mSetLogPb)) {
                    applied.add("FeedItemList.getItems -> in-place ad filter injected");
                }
            }
        }
    }

    private boolean patchFeedItemListGetItems(
        int codeOff, int fItems, int fLogPb, int tAweme,
        int mListIter, int mItHasNext, int mItNext, int mItRemove,
        int mIsAd, int mRawAd, int mSetLogPb
    ) {
        int regs = u16(dex, codeOff);
        int ins = u16(dex, codeOff + 2);
        int outs = u16(dex, codeOff + 4);
        int triesSize = u16(dex, codeOff + 6);
        int insnsSize = u32(dex, codeOff + 12);
        int p0 = regs - ins;
        if (regs < 4 || p0 < 3 || p0 >= 16 || outs < 2) return false;

        // Locate where the original `iget-object v?, p0, items` begins (skipping fetchType == 24 block)
        int start = codeOff + 16;
        int itemsLoadPc = -1;
        int pc = 0;
        while (pc < insnsSize) {
            int off = start + pc * 2;
            int unit0 = u16(dex, off);
            int op = unit0 & 0xFF;
            int step = instructionWidth(off, unit0, pc, insnsSize);
            if (op == 0x54 && pc + 2 <= insnsSize && u16(dex, off + 2) == fItems) {
                itemsLoadPc = pc;
                break;
            }
            pc += step;
        }
        if (itemsLoadPc < 0) return false;

        // Build compact in-place filter + optional setLogPbBean loop starting at itemsLoadPc
        // Uses v0, v1, v2 and p0 (regs >= 4, p0 < 16)
        boolean doLogPb = (fLogPb >= 0 && mSetLogPb >= 0);
        int neededUnits = doLogPb ? 52 : 44;
        if (itemsLoadPc + neededUnits > insnsSize) return false;

        // Compute exact PCs relative to itemsLoadPc
        int base = itemsLoadPc;
        int pcLoadItems = base;            // +0  (2)
        int pcIfItemsNull = base + 2;      // +2  (2)
        int tryStart = base + 4;           // +4  (3) List.iterator
        int pcLoop = base + 8;             // +8  (3+1+2) hasNext -> if-eqz :ret
        int pcRem = base + 34;             // +34 (3+1) remove -> goto :loop
        int pcKeep = base + 38;            // +38 (doLogPb ? 8 : 0)
        int tryEnd = doLogPb ? (base + 46) : (base + 38);
        int pcCatch = tryEnd + 1;          // +1 for goto :ret
        int pcRet = pcCatch + 1;           // +1 for move-exception v0

        // Check catch offset fits 1-byte ULEB128 if tries_size == 1
        if (triesSize == 1 && pcCatch >= 0x80) return false;

        List<Integer> u = new ArrayList<>(64);
        // 0: iget-object v0, p0, items
        u.add(0x0054 | (p0 << 12)); u.add(fItems);
        // 2: if-eqz v0, :ret
        u.add(0x0038); u.add((pcRet - pcIfItemsNull) & 0xFFFF);
        // 4 (tryStart): invoke-interface {v0}, List.iterator()
        u.add(0x1072); u.add(mListIter); u.add(0x0000);
        // 7: move-result-object v2
        u.add(0x020c);
        // 8 (pcLoop): invoke-interface {v2}, Iterator.hasNext()
        u.add(0x1072); u.add(mItHasNext); u.add(0x0002);
        // 11: move-result v0
        u.add(0x000a);
        // 12: if-eqz v0, :ret
        u.add(0x0038); u.add((pcRet - (base + 12)) & 0xFFFF);
        // 14: invoke-interface {v2}, Iterator.next()
        u.add(0x1072); u.add(mItNext); u.add(0x0002);
        // 17: move-result-object v1
        u.add(0x010c);
        // 18: check-cast v1, Aweme
        u.add(0x011f); u.add(tAweme);
        // 20: if-eqz v1, :loop
        u.add(0x0138); u.add((pcLoop - (base + 20)) & 0xFFFF);
        // 22: invoke-virtual {v1}, Aweme.isAd()Z
        u.add(0x106e); u.add(mIsAd); u.add(0x0001);
        // 25: move-result v0
        u.add(0x000a);
        // 26: if-nez v0, :rem
        u.add(0x0039); u.add((pcRem - (base + 26)) & 0xFFFF);
        // 28: invoke-virtual {v1}, Aweme.getAwemeRawAd()
        u.add(0x106e); u.add(mRawAd); u.add(0x0001);
        // 31: move-result-object v0
        u.add(0x000c);
        // 32: if-eqz v0, :keep (or :loop if !doLogPb)
        u.add(0x0038); u.add(((doLogPb ? pcKeep : pcLoop) - (base + 32)) & 0xFFFF);
        // 34 (pcRem): invoke-interface {v2}, Iterator.remove()
        u.add(0x1072); u.add(mItRemove); u.add(0x0002);
        // 37: goto :loop
        u.add(0x0028 | (((pcLoop - (base + 37)) & 0xFF) << 8));
        if (doLogPb) {
            // 38 (pcKeep): iget-object v0, p0, logPb
            u.add(0x0054 | (p0 << 12)); u.add(fLogPb);
            // 40: if-eqz v0, :loop
            u.add(0x0038); u.add((pcLoop - (base + 40)) & 0xFFFF);
            // 42: invoke-virtual {v1, v0}, Aweme.setLogPbBean(LogPbBean)
            u.add(0x206e); u.add(mSetLogPb); u.add(0x0001);
            // 45: goto :loop
            u.add(0x0028 | (((pcLoop - (base + 45)) & 0xFF) << 8));
        }
        // tryEnd: goto :ret (+2 units)
        u.add(0x0028 | (((pcRet - tryEnd) & 0xFF) << 8));
        // pcCatch: move-exception v0
        u.add(0x000d);
        // pcRet: iget-object v0, p0, items; return-object v0
        u.add(0x0054 | (p0 << 12)); u.add(fItems);
        u.add(0x0011);

        // Update try_item + 1-byte catch address if original method has a try/catch block
        if (triesSize == 1) {
            int triesOff = start + insnsSize * 2 + ((insnsSize & 1) == 1 ? 2 : 0);
            int handlerOff = u16(dex, triesOff + 6);
            int handlersBase = triesOff + triesSize * 8;
            int[] hPos = { handlersBase + handlerOff };
            int hSize = readSleb128(dex, hPos);
            if (hSize == 1) {
                readUleb128(dex, hPos); // skip exception type_idx
                int addrByteOff = hPos[0];
                if ((dex[addrByteOff] & 0x80) == 0) {
                    put32(dex, triesOff, tryStart);
                    put16(dex, triesOff + 4, tryEnd - tryStart);
                    dex[addrByteOff] = (byte) pcCatch;
                } else {
                    put16(dex, codeOff + 6, 0);
                }
            } else {
                put16(dex, codeOff + 6, 0);
            }
        } else if (triesSize > 1) {
            put16(dex, codeOff + 6, 0);
        }

        // Write instructions & nop-pad remainder
        for (int i = 0; i < u.size(); i++) {
            put16(dex, start + (itemsLoadPc + i) * 2, u.get(i));
        }
        for (int i = itemsLoadPc + u.size(); i < insnsSize; i++) {
            put16(dex, start + i * 2, 0x0000);
        }
        put32(dex, codeOff + 8, 0); // clear debug_info_off
        return true;
    }

    // =========================================================================
    // 7. Splash & TopView Ads
    // =========================================================================

    private void patchSplashAdService() {
        int classDataOff = findClassDataOff(DESC_SPLASH_SVC);
        if (classDataOff == 0) return;

        int tBool = findTypeIndexByDesc("Z");
        int tVoid = findTypeIndexByDesc("V");
        int tStr = findTypeIndexByDesc("Ljava/lang/String;");
        int tCtx = findTypeIndexByDesc("Landroid/content/Context;");
        int tList = findTypeIndexByDesc("Ljava/util/List;");
        int tAweme = findTypeIndexByDesc(DESC_AWEME);

        int count = 0;
        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0 || (me.access & 0x0008) != 0) continue;
            if ("<init>".equals(getMethodName(me.methodIdx))) continue;
            int pIdx = u16(dex, methodOff + me.methodIdx * 8 + 2);
            int retType = u32(dex, protoOff + pIdx * 12 + 4);
            int[] params = getProtoParams(pIdx);

            if (retType == tBool && params.length == 0) {
                // LJ, LJIILJJIL, LJJIJIIJIL
                if (writeReturnFalse(me.codeOff)) count++;
            } else if (retType == tBool && params.length == 1 && isObjectType(params[0])) {
                // LJJIFFI(Context/Activity) -> show splash ad
                if (writeReturnFalse(me.codeOff)) count++;
            } else if (tAweme >= 0 && retType == tAweme && params.length == 1 && params[0] == tStr) {
                // LJIILL(String) -> TopView Aweme lookup
                if (writeReturnNull(me.codeOff)) count++;
            } else if (retType == tVoid && params.length == 2 && params[0] == tCtx && params[1] == tList) {
                // LJIJJLI(Context, List) -> TopView cache/download
                if (writeReturnVoid(me.codeOff)) count++;
            } else if (tAweme >= 0 && retType == tVoid && params.length == 3
                && params[0] == tCtx && params[1] == tAweme && params[2] == tBool) {
                // LJJJIL(Context, Aweme, boolean)
                if (writeReturnVoid(me.codeOff)) count++;
            } else if (tAweme >= 0 && retType == tVoid && params.length == 2
                && params[0] == tCtx && params[1] == tAweme) {
                // LJIIIIZZ(Context, Aweme)
                if (writeReturnVoid(me.codeOff)) count++;
            } else if (tAweme >= 0 && retType == tVoid && params.length == 1 && params[0] == tAweme) {
                // LJJIIJ(Aweme)
                if (writeReturnVoid(me.codeOff)) count++;
            }
        }
        if (count > 0) {
            applied.add("SplashAdServiceImpl: disabled " + count + " splash/TopView methods");
        }
    }

    private void patchSplashTask(String clsDesc, String label) {
        int classDataOff = findClassDataOff(clsDesc);
        if (classDataOff == 0) return;
        int count = 0;
        int[] pos = new int[1];
        for (MethodEntry me : readClassMethods(classDataOff, pos)) {
            if (me.codeOff == 0) continue;
            String name = getMethodName(me.methodIdx);
            if ("run".equals(name)) {
                if (writeReturnVoid(me.codeOff)) count++;
            } else if ("meetTrigger".equals(name)) {
                if (writeReturnFalse(me.codeOff)) count++;
            }
        }
        if (count > 0) {
            applied.add(label + ": disabled (" + count + " methods)");
        }
    }

    // =========================================================================
    // Low-Level In-Place Bytecode Writers
    // =========================================================================

    private boolean writeReturnFalse(int codeOff) {
        int regs = u16(dex, codeOff);
        int ins = u16(dex, codeOff + 2);
        int insnsSize = u32(dex, codeOff + 12);
        if (regs - ins < 1 || insnsSize < 2) return false;
        writeFullMethodReplacement(codeOff, new int[] { 0x0012, 0x000f });
        return true;
    }

    private boolean writeReturnNull(int codeOff) {
        int regs = u16(dex, codeOff);
        int ins = u16(dex, codeOff + 2);
        int insnsSize = u32(dex, codeOff + 12);
        if (regs - ins < 1 || insnsSize < 2) return false;
        writeFullMethodReplacement(codeOff, new int[] { 0x0012, 0x0011 });
        return true;
    }

    private boolean writeReturnVoid(int codeOff) {
        int insnsSize = u32(dex, codeOff + 12);
        if (insnsSize < 1) return false;
        writeFullMethodReplacement(codeOff, new int[] { 0x000e });
        return true;
    }

    private void writeFullMethodReplacement(int codeOff, int[] insns) {
        int insnsSize = u32(dex, codeOff + 12);
        int start = codeOff + 16;
        for (int i = 0; i < insns.length; i++) {
            put16(dex, start + i * 2, insns[i]);
        }
        for (int i = insns.length; i < insnsSize; i++) {
            put16(dex, start + i * 2, 0x0000); // nop padding
        }
        put16(dex, codeOff + 6, 0); // tries_size = 0
        put32(dex, codeOff + 8, 0); // debug_info_off = 0
    }

    private void updateDexHeaderChecksums() {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(dex, 32, dex.length - 32);
            byte[] sig = sha1.digest();
            System.arraycopy(sig, 0, dex, 12, 20);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        Adler32 adler = new Adler32();
        adler.update(dex, 12, dex.length - 12);
        put32(dex, 8, (int) adler.getValue());
    }

    // =========================================================================
    // DEX Table & Code-Item Readers
    // =========================================================================

    private static final class MethodEntry {
        final int methodIdx;
        final int access;
        final int codeOff;
        MethodEntry(int m, int a, int c) { methodIdx = m; access = a; codeOff = c; }
    }

    private List<MethodEntry> readClassMethods(int classDataOff, int[] pos) {
        pos[0] = classDataOff;
        int sf = readUleb128(dex, pos);
        int inf = readUleb128(dex, pos);
        int dm = readUleb128(dex, pos);
        int vm = readUleb128(dex, pos);
        for (int i = 0; i < sf + inf; i++) {
            readUleb128(dex, pos);
            readUleb128(dex, pos);
        }
        List<MethodEntry> list = new ArrayList<>(dm + vm);
        for (int pass = 0; pass < 2; pass++) {
            int cnt = (pass == 0) ? dm : vm;
            int idx = 0;
            for (int i = 0; i < cnt; i++) {
                idx += readUleb128(dex, pos);
                int access = readUleb128(dex, pos);
                int codeOff = readUleb128(dex, pos);
                list.add(new MethodEntry(idx, access, codeOff));
            }
        }
        return list;
    }

    private boolean codeReferencesStrings(int codeOff, int s1, int s2) {
        int insnsSize = u32(dex, codeOff + 12);
        int start = codeOff + 16;
        boolean f1 = false, f2 = (s2 < 0);
        int pc = 0;
        while (pc < insnsSize) {
            int off = start + pc * 2;
            int unit0 = u16(dex, off);
            int op = unit0 & 0xFF;
            int step = instructionWidth(off, unit0, pc, insnsSize);
            if (op == 0x1a && pc + 2 <= insnsSize) {
                int sIdx = u16(dex, off + 2);
                if (sIdx == s1) f1 = true;
                if (sIdx == s2) f2 = true;
                if (f1 && f2) return true;
            } else if (op == 0x1b && pc + 3 <= insnsSize) {
                int sIdx = u32(dex, off + 2);
                if (sIdx == s1) f1 = true;
                if (sIdx == s2) f2 = true;
                if (f1 && f2) return true;
            }
            pc += step;
        }
        return false;
    }

    private int instructionWidth(int off, int unit0, int pc, int insnsSize) {
        int op = unit0 & 0xFF;
        if (op == 0x00) {
            if (unit0 == 0x0100 && pc + 2 <= insnsSize) return 4 + u16(dex, off + 2) * 2;
            if (unit0 == 0x0200 && pc + 2 <= insnsSize) return 2 + u16(dex, off + 2) * 4;
            if (unit0 == 0x0300 && pc + 4 <= insnsSize) {
                int ew = u16(dex, off + 2);
                int sz = u32(dex, off + 4);
                return 4 + ((sz * ew + 1) >>> 1);
            }
        }
        return INSN_WIDTH[op];
    }

    private int findClassDataOff(String desc) {
        int tIdx = findTypeIndexByDesc(desc);
        return tIdx < 0 ? 0 : findClassDataOffByTypeIdx(tIdx);
    }

    private int findClassDataOffByTypeIdx(int tIdx) {
        for (int i = 0; i < classSize; i++) {
            int base = classOff + i * 32;
            if (u32(dex, base) == tIdx) return u32(dex, base + 24);
        }
        return 0;
    }

    private int findFieldByName(String name) {
        int sIdx = findStringIndex(name);
        if (sIdx < 0) return -1;
        for (int i = 0; i < fieldSize; i++) {
            if (u32(dex, fieldOff + i * 8 + 4) == sIdx) return i;
        }
        return -1;
    }

    private int findField(int clsTypeIdx, String name) {
        if (clsTypeIdx < 0) return -1;
        int sIdx = findStringIndex(name);
        if (sIdx < 0) return -1;
        for (int i = 0; i < fieldSize; i++) {
            int o = fieldOff + i * 8;
            if (u16(dex, o) == clsTypeIdx && u32(dex, o + 4) == sIdx) return i;
        }
        return -1;
    }

    private int findMethodByDesc(String clsDesc, String name, int paramCount) {
        int tIdx = findTypeIndexByDesc(clsDesc);
        int sIdx = findStringIndex(name);
        if (tIdx < 0 || sIdx < 0) return -1;
        for (int i = 0; i < methodSize; i++) {
            int o = methodOff + i * 8;
            if (u16(dex, o) == tIdx && u32(dex, o + 4) == sIdx) {
                int pIdx = u16(dex, o + 2);
                if (getProtoParams(pIdx).length == paramCount) return i;
            }
        }
        return -1;
    }

    private int[] getProtoParams(int protoIdx) {
        int paramsOff = u32(dex, protoOff + protoIdx * 12 + 8);
        if (paramsOff == 0) return new int[0];
        int cnt = u32(dex, paramsOff);
        int[] res = new int[cnt];
        for (int i = 0; i < cnt; i++) res[i] = u16(dex, paramsOff + 4 + i * 2);
        return res;
    }

    private boolean isObjectType(int typeIdx) {
        String d = getTypeDesc(typeIdx);
        return d.startsWith("L") || d.startsWith("[");
    }

    private String getTypeDesc(int typeIdx) {
        return readString(u32(dex, typeOff + typeIdx * 4));
    }

    private String getMethodName(int methodIdx) {
        return readString(u32(dex, methodOff + methodIdx * 8 + 4));
    }

    private int findTypeIndexByDesc(String desc) {
        int sIdx = findStringIndex(desc);
        if (sIdx < 0) return -1;
        int lo = 0, hi = typeSize - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cur = u32(dex, typeOff + mid * 4);
            if (cur < sIdx) lo = mid + 1;
            else if (cur > sIdx) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private int findStringIndex(String target) {
        int lo = 0, hi = strSize - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = readString(mid).compareTo(target);
            if (cmp < 0) lo = mid + 1;
            else if (cmp > 0) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private String readString(int idx) {
        int p = u32(dex, strOff + idx * 4);
        while ((dex[p] & 0x80) != 0) p++;
        p++;
        int start = p;
        while (dex[p] != 0) p++;
        return new String(dex, start, p - start, StandardCharsets.UTF_8);
    }

    private static int readUleb128(byte[] b, int[] pos) {
        int res = 0, shift = 0, p = pos[0];
        while (true) {
            int v = b[p++] & 0xFF;
            res |= (v & 0x7F) << shift;
            if ((v & 0x80) == 0) break;
            shift += 7;
        }
        pos[0] = p;
        return res;
    }

    private static int readSleb128(byte[] b, int[] pos) {
        int res = 0, shift = 0, p = pos[0], v;
        do {
            v = b[p++] & 0xFF;
            res |= (v & 0x7F) << shift;
            shift += 7;
        } while ((v & 0x80) != 0);
        if (shift < 32 && (v & 0x40) != 0) res |= -(1 << shift);
        pos[0] = p;
        return res;
    }

    private static int u16(byte[] b, int o) { return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8); }
    private static int u32(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8) | ((b[o + 2] & 0xFF) << 16) | ((b[o + 3] & 0xFF) << 24);
    }
    private static void put16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); }
    private static void put32(byte[] b, int o, int v) {
        b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); b[o + 2] = (byte) (v >>> 16); b[o + 3] = (byte) (v >>> 24);
    }
}
