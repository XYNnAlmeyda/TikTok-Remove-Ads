package com.noads.tiktok.lsposed;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public final class TikTokNoAdsModule implements IXposedHookLoadPackage {

    private static final String TAG = "[TikTokNoAds] ";
    private static final String SELF_PKG = "com.noads.tiktok.lsposed";
    private static final String PKG_TRILL = "com.ss.android.ugc.trill";
    private static final String PKG_MUSICALLY = "com.zhiliaoapp.musically";
    private static final String CACHE_FILE = "tiktok_noads_lsposed_v1.cache";

    // Cached reflection handles for Aweme ad checks (per process)
    private static volatile Method mIsAd;
    private static volatile Method mIsSoftAd;
    private static volatile Method mGetAwemeRawAd;
    private static volatile Method mGetLiveAwesomeSplashInfo;
    private static volatile boolean awemeMethodsInit;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.packageName == null) return;

        // Self-hook so MainActivity knows LSPosed is active
        if (SELF_PKG.equals(lpparam.packageName)) {
            try {
                XposedHelpers.findAndHookMethod(
                    SELF_PKG + ".MainActivity",
                    lpparam.classLoader,
                    "isModuleActive",
                    XC_MethodReplacement.returnConstant(Boolean.TRUE)
                );
            } catch (Throwable t) {
                XposedBridge.log(TAG + "self-hook error: " + t);
            }
            return;
        }

        if (!PKG_TRILL.equals(lpparam.packageName) && !PKG_MUSICALLY.equals(lpparam.packageName)) {
            return;
        }

        ClassLoader cl = lpparam.classLoader;
        XposedBridge.log(TAG + "Loading hooks for " + lpparam.packageName + " (" + lpparam.processName + ")");

        // 1. Resolve obfuscated targets dynamically (with APK-fingerprint cache)
        DexFingerprintScanner.ScanResult scan = loadOrScan(lpparam.appInfo);
        XposedBridge.log(TAG + "Resolved targets: " + scan);

        // 2. AI Drama / TikTok Minis Interstitial Ads
        hookVePlayerConfig(cl);
        if (scan.minisFreqClass != null && scan.minisFreqMethod != null) {
            hookMinisInterstitialGate(cl, scan.minisFreqClass, scan.minisFreqMethod);
        }

        // 3. Native Mini Drama / Short Drama / Series Ads
        hookShortDramaRealtimeAdRequester(cl);
        hookSeriesBlockingAds(cl);
        if (scan.seriesSyncMethod != null) {
            hookSeriesInnerFeed(cl, scan.seriesSyncMethod);
        }
        if (scan.playNextClass != null) {
            hookSeriesPlayNext(cl, scan.playNextClass);
        }

        // 4. Main TikTok Feed & AI Theater (Cameo) Ads
        hookFeedItemList(cl);

        // 5. Cold/Warm-Start Splash & TopView Ads
        hookSplashAndTopView(cl);
    }

    // =========================================================================
    // Cache + Dynamic DEX Scan
    // =========================================================================

    private static DexFingerprintScanner.ScanResult loadOrScan(ApplicationInfo appInfo) {
        if (appInfo == null || appInfo.sourceDir == null) {
            return new DexFingerprintScanner.ScanResult();
        }
        File baseApk = new File(appInfo.sourceDir);
        String fingerprint = baseApk.length() + ":" + baseApk.lastModified();
        File cacheFile = (appInfo.dataDir != null)
            ? new File(new File(appInfo.dataDir, "cache"), CACHE_FILE)
            : null;

        if (cacheFile != null && cacheFile.isFile()) {
            DexFingerprintScanner.ScanResult cached = readCache(cacheFile, fingerprint);
            if (cached != null) {
                return cached;
            }
        }

        List<File> apks = new ArrayList<>();
        apks.add(baseApk);
        if (appInfo.splitSourceDirs != null) {
            for (String s : appInfo.splitSourceDirs) {
                if (s != null) apks.add(new File(s));
            }
        }

        long t0 = System.currentTimeMillis();
        DexFingerprintScanner.ScanResult scanned = DexFingerprintScanner.scanApks(apks);
        XposedBridge.log(TAG + "DEX scan finished in " + (System.currentTimeMillis() - t0) + "ms");

        if (cacheFile != null && (scanned.minisFreqClass != null || scanned.seriesSyncMethod != null || scanned.playNextClass != null)) {
            writeCache(cacheFile, fingerprint, scanned);
        }
        return scanned;
    }

    private static DexFingerprintScanner.ScanResult readCache(File f, String expectedFp) {
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String fp = br.readLine();
            if (!expectedFp.equals(fp)) return null;
            DexFingerprintScanner.ScanResult r = new DexFingerprintScanner.ScanResult();
            r.minisFreqClass = emptyToNull(br.readLine());
            r.minisFreqMethod = emptyToNull(br.readLine());
            r.seriesSyncMethod = emptyToNull(br.readLine());
            r.playNextClass = emptyToNull(br.readLine());
            return r;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void writeCache(File f, String fp, DexFingerprintScanner.ScanResult r) {
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            File tmp = new File(parent, CACHE_FILE + ".tmp." + android.os.Process.myPid());
            try (FileWriter fw = new FileWriter(tmp)) {
                fw.write(fp + "\n");
                fw.write(nullToEmpty(r.minisFreqClass) + "\n");
                fw.write(nullToEmpty(r.minisFreqMethod) + "\n");
                fw.write(nullToEmpty(r.seriesSyncMethod) + "\n");
                fw.write(nullToEmpty(r.playNextClass) + "\n");
            }
            tmp.renameTo(f);
        } catch (Throwable ignored) {
        }
    }

    private static String emptyToNull(String s) {
        return (s == null || s.isEmpty()) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    // =========================================================================
    // 1. AI Drama / TikTok Minis Interstitial Ads
    // =========================================================================

    private static void hookVePlayerConfig(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.minis.ads.VePlayerEpisodeSwitchInterstitialConfig", cl);
            if (cls == null) return;
            XposedBridge.hookAllConstructors(cls, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    setBooleanFieldSafe(param.thisObject, "enabled", false);
                    setBooleanFieldSafe(param.thisObject, "maxCountBypassForFirstShow", false);
                    setBooleanFieldSafe(param.thisObject, "cooldownBypassForFirstShow", false);
                }
            });
            XposedBridge.log(TAG + "Hooked VePlayerEpisodeSwitchInterstitialConfig");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookVePlayerConfig error: " + t);
        }
    }

    private static void hookMinisInterstitialGate(ClassLoader cl, String clsName, String methodName) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
            if (cls == null) {
                XposedBridge.log(TAG + "Minis freq class not found: " + clsName);
                return;
            }
            Method target = null;
            for (Method m : cls.getDeclaredMethods()) {
                if (!m.getName().equals(methodName)) continue;
                if (!Modifier.isStatic(m.getModifiers())) continue;
                Class<?>[] p = m.getParameterTypes();
                if (p.length == 3 && p[1] == String.class && !m.getReturnType().isPrimitive()) {
                    target = m;
                    break;
                }
            }
            if (target == null) {
                XposedBridge.log(TAG + "Minis freq method signature not matched: " + clsName + "#" + methodName);
                return;
            }

            Object denyDecision = buildDenyInterstitialDecision(target.getReturnType());
            if (denyDecision == null) {
                XposedBridge.log(TAG + "Failed to construct deny decision for " + target.getReturnType().getName());
                return;
            }

            XposedBridge.hookMethod(target, XC_MethodReplacement.returnConstant(denyDecision));
            XposedBridge.log(TAG + "Hooked Minis interstitial gate: " + clsName + "#" + methodName);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookMinisInterstitialGate error: " + t);
        }
    }

    private static Object buildDenyInterstitialDecision(Class<?> decisionCls) throws Throwable {
        // Find reason enum class & AD_DISPLAY_COUNT_REACHED constant
        Class<?> reasonEnumCls = null;
        Object reasonVal = null;
        for (Field f : decisionCls.getDeclaredFields()) {
            if (f.getType().isEnum()) {
                reasonEnumCls = f.getType();
                Object[] constants = reasonEnumCls.getEnumConstants();
                if (constants != null) {
                    for (Object c : constants) {
                        if ("AD_DISPLAY_COUNT_REACHED".equals(((Enum<?>) c).name())) {
                            reasonVal = c;
                            break;
                        }
                    }
                    if (reasonVal == null && constants.length > 0) {
                        reasonVal = constants[0];
                    }
                }
                if (reasonVal != null) break;
            }
        }

        // Prefer exact constructor (boolean, reasonEnumCls, boolean, boolean, boolean, Object)
        for (Constructor<?> ctor : decisionCls.getDeclaredConstructors()) {
            Class<?>[] pt = ctor.getParameterTypes();
            if (pt.length == 6 && pt[0] == boolean.class && pt[1] == reasonEnumCls
                && pt[2] == boolean.class && pt[3] == boolean.class && pt[4] == boolean.class) {
                ctor.setAccessible(true);
                return ctor.newInstance(Boolean.FALSE, reasonVal, Boolean.FALSE, Boolean.FALSE, Boolean.FALSE, null);
            }
        }

        // Fallback: any constructor taking (boolean, reasonEnumCls, ...)
        for (Constructor<?> ctor : decisionCls.getDeclaredConstructors()) {
            Class<?>[] pt = ctor.getParameterTypes();
            if (pt.length >= 2 && pt[0] == boolean.class && pt[1] == reasonEnumCls) {
                ctor.setAccessible(true);
                Object[] args = new Object[pt.length];
                args[0] = Boolean.FALSE;
                args[1] = reasonVal;
                for (int i = 2; i < pt.length; i++) {
                    args[i] = defaultValue(pt[i]);
                }
                return ctor.newInstance(args);
            }
        }
        return null;
    }

    // =========================================================================
    // 2. Native Mini Drama / Short Drama / Series Ads
    // =========================================================================

    private static void hookShortDramaRealtimeAdRequester(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.series.innerfeed.realtimead.ShortDramaRealtimeAdRequester", cl);
            Class<?> awemeCls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.feed.model.Aweme", cl);
            if (cls == null || awemeCls == null) return;
            for (Method m : cls.getDeclaredMethods()) {
                Class<?>[] p = m.getParameterTypes();
                if (Modifier.isStatic(m.getModifiers())
                    && m.getReturnType() == boolean.class
                    && p.length == 1 && p[0] == awemeCls) {
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                    XposedBridge.log(TAG + "Hooked ShortDramaRealtimeAdRequester#" + m.getName());
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookShortDramaRealtimeAdRequester error: " + t);
        }
    }

    private static void hookSeriesBlockingAds(ClassLoader cl) {
        Class<?> awemeCls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.feed.model.Aweme", cl);
        if (awemeCls == null) return;

        // DramaBlockingAdModel.isBlockType() -> false
        try {
            Class<?> modelCls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.commercialize.model.DramaBlockingAdModel", cl);
            if (modelCls != null) {
                XposedHelpers.findAndHookMethod(modelCls, "isBlockType",
                    XC_MethodReplacement.returnConstant(Boolean.FALSE));
                XposedBridge.log(TAG + "Hooked DramaBlockingAdModel.isBlockType");
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "DramaBlockingAdModel hook error: " + t);
        }

        // DramaBlockingAdServiceImpl & SeriesAdServiceImpl: (Aweme)->boolean = false, (Aweme)->Object = null
        String[] services = {
            "com.ss.android.ugc.aweme.impl.DramaBlockingAdServiceImpl",
            "com.ss.android.ugc.aweme.minidrama.common.component.impl.SeriesAdServiceImpl"
        };
        for (String svcName : services) {
            try {
                Class<?> svcCls = XposedHelpers.findClassIfExists(svcName, cl);
                if (svcCls == null) continue;
                int hooked = 0;
                for (Method m : svcCls.getDeclaredMethods()) {
                    if (Modifier.isStatic(m.getModifiers())) continue;
                    Class<?>[] p = m.getParameterTypes();
                    if (p.length == 1 && p[0] == awemeCls) {
                        Class<?> ret = m.getReturnType();
                        if (ret == boolean.class) {
                            XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                            hooked++;
                        } else if (ret != void.class && !ret.isPrimitive()) {
                            XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                            hooked++;
                        }
                    }
                }
                XposedBridge.log(TAG + "Hooked " + svcName + " (" + hooked + " methods)");
            } catch (Throwable t) {
                XposedBridge.log(TAG + svcName + " hook error: " + t);
            }
        }
    }

    private static void hookSeriesInnerFeed(ClassLoader cl, String syncMethodName) {
        try {
            Class<?> vmCls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.series.innerfeed.viewmodel.SeriesInnerFeedViewModel", cl);
            Class<?> reqCls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.series.innerfeed.realtimead.ShortDramaRealtimeAdRequester", cl);
            final Class<?> confCls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.model.DramaAdSingleModeConf", cl);
            final Class<?> paidItemCls = XposedHelpers.findClassIfExists(
                "com.ss.android.ugc.aweme.model.PaidVideoItem", cl);
            if (vmCls == null) return;

            Method syncMethod = null;
            for (Method m : vmCls.getDeclaredMethods()) {
                if (m.getName().equals(syncMethodName) && m.getParameterTypes().length == 1) {
                    syncMethod = m;
                    break;
                }
            }
            if (syncMethod == null) return;

            // Find ShortDramaRealtimeAdRequester field on SeriesInnerFeedViewModel
            Field reqFieldFound = null;
            if (reqCls != null) {
                for (Field f : vmCls.getDeclaredFields()) {
                    if (f.getType() == reqCls) {
                        f.setAccessible(true);
                        reqFieldFound = f;
                        break;
                    }
                }
            }
            final Field reqField = reqFieldFound;

            // Replace SeriesInnerFeedViewModel.X53(uFu) so realtime ad requester stays disabled
            XposedBridge.hookMethod(syncMethod, new XC_MethodReplacement() {
                @Override
                protected Object replaceHookedMethod(MethodHookParam param) {
                    try {
                        if (reqField != null && param.thisObject != null) {
                            Object requester = reqField.get(param.thisObject);
                            if (requester != null) {
                                disableRealtimeAdRequester(requester, confCls);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                    return null;
                }
            });
            XposedBridge.log(TAG + "Hooked SeriesInnerFeedViewModel#" + syncMethodName);

            // Hook the data wrapper class (LX/0uFu;) constructors to disable enableAd & filter bundled drama ads
            Class<?> dataWrapperCls = syncMethod.getParameterTypes()[0];
            if (dataWrapperCls != null && !dataWrapperCls.isPrimitive()) {
                XposedBridge.hookAllConstructors(dataWrapperCls, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        Object obj = param.thisObject;
                        if (obj == null) return;
                        for (Field f : obj.getClass().getDeclaredFields()) {
                            try {
                                if (Modifier.isStatic(f.getModifiers())) continue;
                                Class<?> ft = f.getType();
                                if (ft == boolean.class) {
                                    f.setAccessible(true);
                                    f.setBoolean(obj, false);
                                } else if (confCls != null && ft == confCls) {
                                    f.setAccessible(true);
                                    f.set(obj, null);
                                } else if (List.class.isAssignableFrom(ft) && paidItemCls != null) {
                                    f.setAccessible(true);
                                    Object val = f.get(obj);
                                    if (val instanceof List) {
                                        List<?> list = (List<?>) val;
                                        List<Object> filtered = filterDramaWrapperList(list, paidItemCls);
                                        if (filtered != null) {
                                            f.set(obj, filtered);
                                        }
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                });
                XposedBridge.log(TAG + "Hooked series data wrapper constructors: " + dataWrapperCls.getName());
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookSeriesInnerFeed error: " + t);
        }
    }

    private static void disableRealtimeAdRequester(Object requester, Class<?> confCls) {
        for (Field f : requester.getClass().getDeclaredFields()) {
            try {
                if (Modifier.isStatic(f.getModifiers())) continue;
                if (f.getType() == boolean.class) {
                    f.setAccessible(true);
                    f.setBoolean(requester, false);
                } else if (confCls != null && f.getType() == confCls) {
                    f.setAccessible(true);
                    f.set(requester, null);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static List<Object> filterDramaWrapperList(List<?> list, Class<?> paidItemCls) {
        if (list == null || list.isEmpty()) return null;
        // Detect if elements are PaidVideoItem directly OR wrapper objects (LX/0uGC;) holding PaidVideoItem
        Object first = null;
        for (Object item : list) {
            if (item != null) { first = item; break; }
        }
        if (first == null) return null;

        Field itemField = null;
        boolean directPaidItem = paidItemCls.isInstance(first);
        if (!directPaidItem) {
            for (Field f : first.getClass().getDeclaredFields()) {
                if (!Modifier.isStatic(f.getModifiers()) && f.getType() == paidItemCls) {
                    f.setAccessible(true);
                    itemField = f;
                    break;
                }
            }
            if (itemField == null) return null; // Not a video list (e.g. PurchaseOption list)
        }

        boolean removedAny = false;
        List<Object> kept = new ArrayList<>(list.size());
        for (Object elem : list) {
            if (elem == null) continue;
            try {
                Object paidItem = directPaidItem ? elem : itemField.get(elem);
                if (paidItem != null && isPaidVideoItemAd(paidItem)) {
                    removedAny = true;
                    continue;
                }
            } catch (Throwable ignored) {
            }
            kept.add(elem);
        }
        return removedAny ? kept : null;
    }

    private static void hookSeriesPlayNext(ClassLoader cl, String playNextClsName) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists(playNextClsName, cl);
            Class<?> awemeCls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.feed.model.Aweme", cl);
            final Class<?> paidItemCls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.model.PaidVideoItem", cl);
            if (cls == null || awemeCls == null || paidItemCls == null) return;

            for (Method m : cls.getDeclaredMethods()) {
                if (Modifier.isStatic(m.getModifiers())) continue;
                if (m.getReturnType() != Object.class) continue;
                boolean hasAwemeParam = false;
                for (Class<?> p : m.getParameterTypes()) {
                    if (p == awemeCls) { hasAwemeParam = true; break; }
                }
                if (!hasAwemeParam) continue;

                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        Object res = param.getResult();
                        if (res == null || !"kotlin.Pair".equals(res.getClass().getName())) return;
                        try {
                            Object first = XposedHelpers.callMethod(res, "getFirst");
                            if (first instanceof List) {
                                stripPaidVideoItemAdsInPlace((List<?>) first, paidItemCls);
                            }
                            Object second = XposedHelpers.callMethod(res, "getSecond");
                            if (second != null) {
                                Object pvl = XposedHelpers.getObjectField(second, "paidVideoList");
                                if (pvl instanceof List) {
                                    stripPaidVideoItemAdsInPlace((List<?>) pvl, paidItemCls);
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
                XposedBridge.log(TAG + "Hooked ISeriesPlayNextService: " + playNextClsName + "#" + m.getName());
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookSeriesPlayNext error: " + t);
        }
    }

    private static void stripPaidVideoItemAdsInPlace(List<?> list, Class<?> paidItemCls) {
        if (list == null || list.isEmpty()) return;
        try {
            Iterator<?> it = list.iterator();
            while (it.hasNext()) {
                Object elem = it.next();
                if (paidItemCls.isInstance(elem) && isPaidVideoItemAd(elem)) {
                    it.remove();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private static boolean isPaidVideoItemAd(Object paidItem) {
        try {
            Object aweme = XposedHelpers.getObjectField(paidItem, "aweme");
            return isAdAweme(aweme, false);
        } catch (Throwable ignored) {
            return false;
        }
    }

    // =========================================================================
    // 3. Main TikTok Feed & AI Theater (Cameo) Ads
    // =========================================================================

    private static void hookFeedItemList(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.feed.model.FeedItemList", cl);
            if (cls == null) return;

            XposedHelpers.findAndHookMethod(cls, "getItems", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (!(res instanceof List)) return;
                    List<?> list = (List<?>) res;
                    if (list.isEmpty()) return;

                    List<?> filtered = filterAwemeAds(list);
                    if (filtered != list) {
                        param.setResult(filtered);
                        try {
                            Object curItems = XposedHelpers.getObjectField(param.thisObject, "items");
                            if (curItems == list) {
                                XposedHelpers.setObjectField(param.thisObject, "items", filtered);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            });

            XposedHelpers.findAndHookMethod(cls, "getPreloadAds",
                XC_MethodReplacement.returnConstant(null));
            XposedHelpers.findAndHookMethod(cls, "isHasAd",
                XC_MethodReplacement.returnConstant(Boolean.FALSE));

            XposedBridge.log(TAG + "Hooked FeedItemList (getItems, getPreloadAds, isHasAd)");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hookFeedItemList error: " + t);
        }
    }

    private static List<?> filterAwemeAds(List<?> list) {
        try {
            Iterator<?> it = list.iterator();
            while (it.hasNext()) {
                Object item = it.next();
                if (item != null && isAdAweme(item, true)) {
                    it.remove();
                }
            }
            return list;
        } catch (UnsupportedOperationException uoe) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) {
                if (item != null && !isAdAweme(item, true)) {
                    copy.add(item);
                }
            }
            return copy;
        } catch (Throwable ignored) {
            return list;
        }
    }

    private static boolean isAdAweme(Object aweme, boolean checkLiveSplash) {
        if (aweme == null) return false;
        if (!awemeMethodsInit) {
            initAwemeMethods(aweme.getClass());
        }
        try {
            if (mIsAd != null && Boolean.TRUE.equals(mIsAd.invoke(aweme))) return true;
            if (mIsSoftAd != null && Boolean.TRUE.equals(mIsSoftAd.invoke(aweme))) return true;
            if (mGetAwemeRawAd != null && mGetAwemeRawAd.invoke(aweme) != null) return true;
            if (checkLiveSplash && mGetLiveAwesomeSplashInfo != null && mGetLiveAwesomeSplashInfo.invoke(aweme) != null) return true;
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static synchronized void initAwemeMethods(Class<?> awemeCls) {
        if (awemeMethodsInit) return;
        try { mIsAd = awemeCls.getMethod("isAd"); } catch (Throwable ignored) {}
        try { mIsSoftAd = awemeCls.getMethod("isSoftAd"); } catch (Throwable ignored) {}
        try { mGetAwemeRawAd = awemeCls.getMethod("getAwemeRawAd"); } catch (Throwable ignored) {}
        try { mGetLiveAwesomeSplashInfo = awemeCls.getMethod("getLiveAwesomeSplashInfo"); } catch (Throwable ignored) {}
        awemeMethodsInit = true;
    }

    // =========================================================================
    // 4. Cold/Warm-Start Splash & TopView Ads
    // =========================================================================

    private static void hookSplashAndTopView(ClassLoader cl) {
        Class<?> awemeCls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.feed.model.Aweme", cl);

        try {
            Class<?> splashCls = XposedHelpers.findClassIfExists(
                "com.bytedance.ies.ugc.aweme.commercialize.splash.core.SplashAdServiceImpl", cl);
            if (splashCls != null) {
                int hooked = 0;
                for (Method m : splashCls.getDeclaredMethods()) {
                    if (Modifier.isStatic(m.getModifiers())) continue;
                    Class<?>[] p = m.getParameterTypes();
                    Class<?> ret = m.getReturnType();
                    if (ret == boolean.class && p.length == 0) {
                        // LJ, LJIILJJIL, LJJIJIIJIL
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                        hooked++;
                    } else if (ret == boolean.class && p.length == 1 && Context.class.isAssignableFrom(p[0])) {
                        // LJJIFFI(Context/Activity) -> show splash ad
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                        hooked++;
                    } else if (awemeCls != null && ret == awemeCls && p.length == 1 && p[0] == String.class) {
                        // LJIILL(String) -> TopView Aweme lookup
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                        hooked++;
                    } else if (ret == void.class && p.length == 2 && p[0] == Context.class && p[1] == List.class) {
                        // LJIJJLI(Context, List) -> TopView download/cache
                        XposedBridge.hookMethod(m, XC_MethodReplacement.DO_NOTHING);
                        hooked++;
                    } else if (awemeCls != null && ret == void.class && p.length == 3
                        && p[0] == Context.class && p[1] == awemeCls && p[2] == boolean.class) {
                        // LJJJIL(Context, Aweme, boolean) -> TopView/Splash listeners
                        XposedBridge.hookMethod(m, XC_MethodReplacement.DO_NOTHING);
                        hooked++;
                    } else if (awemeCls != null && ret == void.class && p.length == 2
                        && p[0] == Context.class && p[1] == awemeCls) {
                        // LJIIIIZZ(Context, Aweme)
                        XposedBridge.hookMethod(m, XC_MethodReplacement.DO_NOTHING);
                        hooked++;
                    } else if (awemeCls != null && ret == void.class && p.length == 1 && p[0] == awemeCls) {
                        // LJJIIJ(Aweme)
                        XposedBridge.hookMethod(m, XC_MethodReplacement.DO_NOTHING);
                        hooked++;
                    }
                }
                XposedBridge.log(TAG + "Hooked SplashAdServiceImpl (" + hooked + " methods)");
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + "SplashAdServiceImpl hook error: " + t);
        }

        String[] splashTasks = {
            "com.bytedance.ies.ugc.aweme.commercialize.splash.topview.RealTimeSplashTask",
            "com.bytedance.ies.ugc.aweme.commercialize.splash.topview.TopViewPreloadTask"
        };
        for (String taskName : splashTasks) {
            try {
                Class<?> taskCls = XposedHelpers.findClassIfExists(taskName, cl);
                if (taskCls == null) continue;
                XposedBridge.hookAllMethods(taskCls, "run", XC_MethodReplacement.DO_NOTHING);
                XposedBridge.hookAllMethods(taskCls, "meetTrigger", XC_MethodReplacement.returnConstant(Boolean.FALSE));
                XposedBridge.log(TAG + "Hooked " + taskName);
            } catch (Throwable t) {
                XposedBridge.log(TAG + taskName + " hook error: " + t);
            }
        }
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static void setBooleanFieldSafe(Object obj, String fieldName, boolean value) {
        if (obj == null) return;
        try {
            XposedHelpers.setBooleanField(obj, fieldName, value);
        } catch (Throwable ignored) {
        }
    }

    private static Object defaultValue(Class<?> t) {
        if (t == boolean.class) return Boolean.FALSE;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == float.class) return 0f;
        if (t == double.class) return 0d;
        if (t == short.class) return (short) 0;
        if (t == byte.class) return (byte) 0;
        if (t == char.class) return '\0';
        return null;
    }
}
