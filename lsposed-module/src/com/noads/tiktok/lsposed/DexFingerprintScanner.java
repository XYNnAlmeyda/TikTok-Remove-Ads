package com.noads.tiktok.lsposed;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java DEX binary scanner that resolves obfuscated TikTok classes and methods
 * dynamically using stable string and interface anchors.
 *
 * Uses O(log N) binary search on DEX string_ids/type_ids to skip ~95% of DEX files
 * without parsing class_defs or bytecode.
 */
public final class DexFingerprintScanner {

    public static final String ANCHOR_MINIS_CFG = "minis_ve_player_episode_switch_interstitial_config";
    public static final String ANCHOR_MINIS_LOG = "isAdCanShow, adClosedCount:";
    public static final String ANCHOR_SERIES_AB = "mini_drama_ad_single_mode_client";
    public static final String ANCHOR_SERIES_LOG = "syncConf: enabled=";
    public static final String DESC_SERIES_VM = "Lcom/ss/android/ugc/aweme/series/innerfeed/viewmodel/SeriesInnerFeedViewModel;";
    public static final String DESC_PLAY_NEXT_IFACE = "Lcom/ss/android/ugc/aweme/service/ISeriesPlayNextService;";

    public static final class ScanResult {
        public String minisFreqClass;
        public String minisFreqMethod;
        public String seriesSyncMethod;
        public String playNextClass;

        public boolean isComplete() {
            return minisFreqClass != null
                && minisFreqMethod != null
                && seriesSyncMethod != null
                && playNextClass != null;
        }

        @Override
        public String toString() {
            return "ScanResult{minisFreq=" + minisFreqClass + "#" + minisFreqMethod
                + ", seriesSync=" + seriesSyncMethod
                + ", playNext=" + playNextClass + "}";
        }
    }

    // Dalvik opcode widths in 16-bit code units (0 = invalid/unused -> advance by 1).
    private static final byte[] INSN_WIDTH = buildInsnWidthTable();

    private static byte[] buildInsnWidthTable() {
        byte[] w = new byte[256];
        for (int i = 0; i < 256; i++) w[i] = 1;
        // 2-unit instructions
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
        // 3-unit instructions
        int[] w3 = {
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
            0xfa, 0xfb, 0xfc, 0xfd
        };
        for (int op : w3) w[op] = 3;
        // 4-unit instructions (invoke-polymorphic)
        w[0xfa] = 4;
        w[0xfb] = 4;
        // 5-unit instructions (const-wide)
        w[0x18] = 5;
        return w;
    }

    public static ScanResult scanApks(List<File> apkFiles) {
        ScanResult result = new ScanResult();
        for (File apk : apkFiles) {
            if (apk == null || !apk.isFile()) continue;
            try (ZipFile zf = new ZipFile(apk)) {
                Enumeration<? extends ZipEntry> entries = zf.entries();
                while (entries.hasMoreElements()) {
                    if (result.isComplete()) return result;
                    ZipEntry ze = entries.nextElement();
                    String name = ze.getName();
                    if (!name.endsWith(".dex") || name.indexOf('/') >= 0) continue;
                    byte[] dex = readEntry(zf, ze);
                    if (dex.length < 112) continue;
                    if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') continue;
                    scanSingleDex(dex, result);
                }
            } catch (Throwable ignored) {
            }
        }
        return result;
    }

    private static byte[] readEntry(ZipFile zf, ZipEntry ze) throws IOException {
        int size = ze.getSize() > 0 && ze.getSize() < 64 * 1024 * 1024 ? (int) ze.getSize() : 65536;
        ByteArrayOutputStream bos = new ByteArrayOutputStream(size);
        byte[] buf = new byte[32768];
        try (InputStream is = new BufferedInputStream(zf.getInputStream(ze), 32768)) {
            int n;
            while ((n = is.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
        }
        return bos.toByteArray();
    }

    private static void scanSingleDex(byte[] dex, ScanResult res) {
        int strSize = u32(dex, 56);
        int strOff = u32(dex, 60);
        int typeSize = u32(dex, 64);
        int typeOff = u32(dex, 68);
        int methodOff = u32(dex, 92);
        int classSize = u32(dex, 96);
        int classOff = u32(dex, 100);

        // 1. Minis interstitial frequency gate (LX/15Cj;.LIZJ)
        if (res.minisFreqClass == null) {
            int sCfg = findStringIndex(dex, strSize, strOff, ANCHOR_MINIS_CFG);
            if (sCfg >= 0) {
                int sLog = findStringIndex(dex, strSize, strOff, ANCHOR_MINIS_LOG);
                if (sLog >= 0) {
                    findMethodReferencingStrings(dex, strOff, typeOff, methodOff, classSize, classOff, -1, sCfg, sLog, res, true);
                }
            }
        }

        // 2. SeriesInnerFeedViewModel realtime ad sync method (X53)
        if (res.seriesSyncMethod == null) {
            int sVm = findStringIndex(dex, strSize, strOff, DESC_SERIES_VM);
            if (sVm >= 0) {
                int vmTypeIdx = findTypeIndex(dex, typeSize, typeOff, sVm);
                int sAb = findStringIndex(dex, strSize, strOff, ANCHOR_SERIES_AB);
                int sLog = findStringIndex(dex, strSize, strOff, ANCHOR_SERIES_LOG);
                int primary = sAb >= 0 ? sAb : sLog;
                if (vmTypeIdx >= 0 && primary >= 0) {
                    findMethodReferencingStrings(dex, strOff, typeOff, methodOff, classSize, classOff, vmTypeIdx, primary, -1, res, false);
                }
            }
        }

        // 3. ISeriesPlayNextService implementation (LX/0uHw;)
        if (res.playNextClass == null) {
            int sIface = findStringIndex(dex, strSize, strOff, DESC_PLAY_NEXT_IFACE);
            if (sIface >= 0) {
                int ifaceTypeIdx = findTypeIndex(dex, typeSize, typeOff, sIface);
                if (ifaceTypeIdx >= 0) {
                    String impl = findImplementor(dex, strOff, typeOff, classSize, classOff, ifaceTypeIdx);
                    if (impl != null) {
                        res.playNextClass = descriptorToClassName(impl);
                    }
                }
            }
        }
    }

    private static String findImplementor(byte[] dex, int strOff, int typeOff, int classSize, int classOff, int ifaceTypeIdx) {
        for (int i = 0; i < classSize; i++) {
            int base = classOff + i * 32;
            int ifacesOff = u32(dex, base + 12);
            if (ifacesOff == 0) continue;
            int count = u32(dex, ifacesOff);
            for (int j = 0; j < count; j++) {
                int tIdx = u16(dex, ifacesOff + 4 + j * 2);
                if (tIdx == ifaceTypeIdx) {
                    int clsTypeIdx = u32(dex, base);
                    int clsStrIdx = u32(dex, typeOff + clsTypeIdx * 4);
                    return readString(dex, strOff, clsStrIdx);
                }
            }
        }
        return null;
    }

    private static void findMethodReferencingStrings(
        byte[] dex, int strOff, int typeOff, int methodOff,
        int classSize, int classOff,
        int restrictClassTypeIdx, int targetStr1, int targetStr2,
        ScanResult res, boolean isMinis
    ) {
        int[] pos = new int[1];
        for (int i = 0; i < classSize; i++) {
            int base = classOff + i * 32;
            int clsTypeIdx = u32(dex, base);
            if (restrictClassTypeIdx >= 0 && clsTypeIdx != restrictClassTypeIdx) continue;
            int classDataOff = u32(dex, base + 24);
            if (classDataOff == 0) continue;

            pos[0] = classDataOff;
            int staticFields = readUleb128(dex, pos);
            int instFields = readUleb128(dex, pos);
            int directMethods = readUleb128(dex, pos);
            int virtualMethods = readUleb128(dex, pos);

            // Skip fields
            int skipFields = staticFields + instFields;
            for (int f = 0; f < skipFields; f++) {
                readUleb128(dex, pos);
                readUleb128(dex, pos);
            }

            // Scan direct methods, then virtual methods
            for (int pass = 0; pass < 2; pass++) {
                int mCount = (pass == 0) ? directMethods : virtualMethods;
                int methodIdx = 0;
                for (int m = 0; m < mCount; m++) {
                    methodIdx += readUleb128(dex, pos);
                    int access = readUleb128(dex, pos);
                    int codeOff = readUleb128(dex, pos);
                    if (codeOff == 0) continue;
                    // For Minis frequency gate, must be static (0x0008)
                    if (isMinis && (access & 0x0008) == 0) continue;

                    if (codeReferencesStrings(dex, codeOff, targetStr1, targetStr2)) {
                        int nameIdx = u32(dex, methodOff + methodIdx * 8 + 4);
                        String mName = readString(dex, strOff, nameIdx);
                        if (isMinis) {
                            int clsStrIdx = u32(dex, typeOff + clsTypeIdx * 4);
                            res.minisFreqClass = descriptorToClassName(readString(dex, strOff, clsStrIdx));
                            res.minisFreqMethod = mName;
                        } else {
                            res.seriesSyncMethod = mName;
                        }
                        return;
                    }
                }
            }
            if (restrictClassTypeIdx >= 0) return;
        }
    }

    private static boolean codeReferencesStrings(byte[] dex, int codeOff, int target1, int target2) {
        int insnsSize = u32(dex, codeOff + 12);
        int start = codeOff + 16;
        boolean found1 = false;
        boolean found2 = (target2 < 0);
        int pc = 0;
        while (pc < insnsSize) {
            int off = start + pc * 2;
            int unit0 = u16(dex, off);
            int op = unit0 & 0xFF;
            if (op == 0x00) {
                // Handle Dalvik payload pseudo-instructions
                if (unit0 == 0x0100 && pc + 2 <= insnsSize) {
                    // packed-switch-payload: 4 + size * 2 units
                    int sz = u16(dex, off + 2);
                    pc += 4 + sz * 2;
                    continue;
                } else if (unit0 == 0x0200 && pc + 2 <= insnsSize) {
                    // sparse-switch-payload: 2 + size * 4 units
                    int sz = u16(dex, off + 2);
                    pc += 2 + sz * 4;
                    continue;
                } else if (unit0 == 0x0300 && pc + 4 <= insnsSize) {
                    // fill-array-data-payload: 4 + (size * elemWidth + 1) / 2 units
                    int elemWidth = u16(dex, off + 2);
                    int sz = u32(dex, off + 4);
                    pc += 4 + ((sz * elemWidth + 1) >>> 1);
                    continue;
                }
            } else if (op == 0x1a && pc + 2 <= insnsSize) {
                // const-string vAA, string@BBBB
                int sIdx = u16(dex, off + 2);
                if (sIdx == target1) found1 = true;
                if (sIdx == target2) found2 = true;
                if (found1 && found2) return true;
            } else if (op == 0x1b && pc + 3 <= insnsSize) {
                // const-string/jumbo vAA, string@BBBBBBBB
                int sIdx = u32(dex, off + 2);
                if (sIdx == target1) found1 = true;
                if (sIdx == target2) found2 = true;
                if (found1 && found2) return true;
            }
            pc += INSN_WIDTH[op];
        }
        return false;
    }

    private static int findStringIndex(byte[] dex, int strSize, int strOff, String target) {
        int lo = 0;
        int hi = strSize - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            String s = readString(dex, strOff, mid);
            int cmp = s.compareTo(target);
            if (cmp < 0) lo = mid + 1;
            else if (cmp > 0) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private static int findTypeIndex(byte[] dex, int typeSize, int typeOff, int targetStrIdx) {
        int lo = 0;
        int hi = typeSize - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int sIdx = u32(dex, typeOff + mid * 4);
            if (sIdx < targetStrIdx) lo = mid + 1;
            else if (sIdx > targetStrIdx) hi = mid - 1;
            else return mid;
        }
        return -1;
    }

    private static String readString(byte[] dex, int strOff, int idx) {
        int dataOff = u32(dex, strOff + idx * 4);
        // Skip ULEB128 utf16_size
        int p = dataOff;
        while ((dex[p] & 0x80) != 0) p++;
        p++;
        int start = p;
        while (dex[p] != 0) p++;
        return new String(dex, start, p - start, StandardCharsets.UTF_8);
    }

    private static int readUleb128(byte[] dex, int[] pos) {
        int result = 0;
        int shift = 0;
        int p = pos[0];
        while (true) {
            int b = dex[p++] & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        pos[0] = p;
        return result;
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int u32(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static String descriptorToClassName(String desc) {
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length() - 1).replace('/', '.');
        }
        return desc;
    }

    // Standalone CLI self-test entry point for verifying against any TikTok APK on PC.
    public static void main(String[] args) {
        if (args.length == 0) {
            System.err.println("Usage: DexFingerprintScanner <apk1> [apk2...]");
            System.exit(1);
        }
        List<File> files = new ArrayList<>();
        for (String a : args) files.add(new File(a));
        long t0 = System.currentTimeMillis();
        ScanResult r = scanApks(files);
        long dt = System.currentTimeMillis() - t0;
        System.out.println("Scanned in " + dt + " ms -> " + r + " (complete=" + r.isComplete() + ")");
        if (!r.isComplete()) System.exit(2);
    }
}
