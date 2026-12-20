package com.noads.tiktok.patcher;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * High-speed streaming ZIP reader/writer tailored for large Android APKs (400MB+).
 *
 * Untouched entries are copied as raw compressed bytes verbatim (zero recompression,
 * ~3 seconds for 465 MB on mobile CPUs), while only the ~7 patched DEX files are
 * inflated, patched in-place, and re-deflated.
 */
public final class RawZipRepacker {

    public interface EntryPatcher {
        /**
         * Called for root-level .dex entries. Return modified DEX bytes if patched,
         * or null to copy the original raw compressed entry verbatim.
         */
        byte[] patchDexIfNeeded(String name, byte[] dexBytes);
    }

    public interface ProgressListener {
        void onProgress(int done, int total, String message);
    }

    private static final class EntryMeta {
        String name;
        byte[] nameBytes;
        int versionMadeBy;
        int versionNeeded;
        int flags;
        int method;
        int dosTime;
        int dosDate;
        long crc;
        long compSize;
        long uncompSize;
        int internalAttr;
        long externalAttr;
        long origLocalHeaderOff;
        long newLocalHeaderOff;
    }

    public static void repack(
        File inApk,
        File outApk,
        EntryPatcher dexPatcher,
        ProgressListener progress
    ) throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(inApk, "r")) {
            List<EntryMeta> entries = readCentralDirectory(raf);
            int total = entries.size();
            List<EntryMeta> written = new ArrayList<>(total);

            try (BufferedOutputStream out = new BufferedOutputStream(new FileOutputStream(outApk), 262144)) {
                long offset = 0;
                byte[] copyBuf = new byte[131072];
                int idx = 0;

                for (EntryMeta e : entries) {
                    idx++;
                    if (isSignatureFile(e.name)) continue;

                    // Locate raw compressed payload in input APK
                    raf.seek(e.origLocalHeaderOff);
                    byte[] lfh = new byte[30];
                    raf.readFully(lfh);
                    if (u32(lfh, 0) != 0x04034b50L) {
                        throw new IOException("Bad local header for " + e.name);
                    }
                    int lfhNameLen = u16(lfh, 26);
                    int lfhExtraLen = u16(lfh, 28);
                    long rawDataOff = e.origLocalHeaderOff + 30L + lfhNameLen + lfhExtraLen;

                    boolean isRootDex = e.name.endsWith(".dex") && e.name.indexOf('/') < 0;
                    byte[] patchedRawPayload = null;
                    int outMethod = e.method;
                    long outCrc = e.crc;
                    long outCompSize = e.compSize;
                    long outUncompSize = e.uncompSize;

                    if (isRootDex && dexPatcher != null) {
                        if (progress != null) {
                            progress.onProgress(idx, total, "Scanning " + e.name + "...");
                        }
                        byte[] rawComp = readBytes(raf, rawDataOff, (int) e.compSize);
                        byte[] dexBytes = (e.method == 0) ? rawComp : inflateRaw(rawComp, (int) e.uncompSize);
                        byte[] patchedDex = dexPatcher.patchDexIfNeeded(e.name, dexBytes);
                        if (patchedDex != null) {
                            CRC32 crc = new CRC32();
                            crc.update(patchedDex);
                            outCrc = crc.getValue();
                            outUncompSize = patchedDex.length;
                            if (e.method == 0) {
                                patchedRawPayload = patchedDex;
                                outMethod = 0;
                            } else {
                                patchedRawPayload = deflateRaw(patchedDex);
                                outMethod = 8;
                            }
                            outCompSize = patchedRawPayload.length;
                        }
                    } else if (progress != null && (idx % 1000 == 0 || idx == total)) {
                        progress.onProgress(idx, total, "Copying entries (" + idx + "/" + total + ")");
                    }

                    // Write clean local file header (no data descriptor, clean extra field)
                    int outFlags = e.flags & ~0x08; // clear data-descriptor bit since sizes/CRC are in LFH
                    e.newLocalHeaderOff = offset;
                    e.flags = outFlags;
                    e.method = outMethod;
                    e.crc = outCrc;
                    e.compSize = outCompSize;
                    e.uncompSize = outUncompSize;

                    byte[] newLfh = new byte[30];
                    put32(newLfh, 0, 0x04034b50L);
                    put16(newLfh, 4, outMethod == 8 ? 20 : 10);
                    put16(newLfh, 6, outFlags);
                    put16(newLfh, 8, outMethod);
                    put16(newLfh, 10, e.dosTime);
                    put16(newLfh, 12, e.dosDate);
                    put32(newLfh, 14, outCrc);
                    put32(newLfh, 18, outCompSize);
                    put32(newLfh, 22, outUncompSize);
                    put16(newLfh, 26, e.nameBytes.length);
                    put16(newLfh, 28, 0);

                    out.write(newLfh);
                    out.write(e.nameBytes);
                    offset += 30L + e.nameBytes.length;

                    if (patchedRawPayload != null) {
                        out.write(patchedRawPayload);
                        offset += patchedRawPayload.length;
                    } else {
                        raf.seek(rawDataOff);
                        long rem = e.compSize;
                        while (rem > 0) {
                            int n = raf.read(copyBuf, 0, (int) Math.min(copyBuf.length, rem));
                            if (n < 0) throw new IOException("Unexpected EOF copying " + e.name);
                            out.write(copyBuf, 0, n);
                            rem -= n;
                            offset += n;
                        }
                    }
                    written.add(e);
                }

                // Write Central Directory
                long cdOffset = offset;
                long cdSize = 0;
                for (EntryMeta e : written) {
                    byte[] cd = new byte[46];
                    put32(cd, 0, 0x02014b50L);
                    put16(cd, 4, e.versionMadeBy == 0 ? 20 : e.versionMadeBy);
                    put16(cd, 6, e.method == 8 ? 20 : 10);
                    put16(cd, 8, e.flags);
                    put16(cd, 10, e.method);
                    put16(cd, 12, e.dosTime);
                    put16(cd, 14, e.dosDate);
                    put32(cd, 16, e.crc);
                    put32(cd, 20, e.compSize);
                    put32(cd, 24, e.uncompSize);
                    put16(cd, 28, e.nameBytes.length);
                    put16(cd, 30, 0);
                    put16(cd, 32, 0);
                    put16(cd, 34, 0);
                    put16(cd, 36, e.internalAttr);
                    put32(cd, 38, e.externalAttr);
                    put32(cd, 42, e.newLocalHeaderOff);
                    out.write(cd);
                    out.write(e.nameBytes);
                    cdSize += 46L + e.nameBytes.length;
                }

                // Write End of Central Directory
                byte[] eocd = new byte[22];
                put32(eocd, 0, 0x06054b50L);
                put16(eocd, 4, 0);
                put16(eocd, 6, 0);
                put16(eocd, 8, written.size());
                put16(eocd, 10, written.size());
                put32(eocd, 12, cdSize);
                put32(eocd, 16, cdOffset);
                put16(eocd, 20, 0);
                out.write(eocd);
                out.flush();
            }
        }
    }

    private static boolean isSignatureFile(String name) {
        if ("stamp-cert-sha256".equals(name)) return true;
        if (!name.startsWith("META-INF/")) return false;
        String rest = name.substring("META-INF/".length());
        if (rest.indexOf('/') >= 0) return false;
        String u = rest.toUpperCase();
        return u.equals("MANIFEST.MF")
            || u.endsWith(".SF")
            || u.endsWith(".RSA")
            || u.endsWith(".DSA")
            || u.endsWith(".EC");
    }

    private static List<EntryMeta> readCentralDirectory(RandomAccessFile raf) throws IOException {
        long fileLen = raf.length();
        int searchLen = (int) Math.min(fileLen, 65557);
        byte[] tail = new byte[searchLen];
        raf.seek(fileLen - searchLen);
        raf.readFully(tail);

        int eocdPos = -1;
        for (int i = searchLen - 22; i >= 0; i--) {
            if (u32(tail, i) == 0x06054b50L) {
                int commentLen = u16(tail, i + 20);
                if (i + 22 + commentLen == searchLen) {
                    eocdPos = i;
                    break;
                }
            }
        }
        if (eocdPos < 0) throw new IOException("Not a valid APK/ZIP (EOCD not found)");

        int entryCount = u16(tail, eocdPos + 10);
        long cdSize = u32(tail, eocdPos + 12);
        long cdOff = u32(tail, eocdPos + 16);

        byte[] cdBuf = new byte[(int) cdSize];
        raf.seek(cdOff);
        raf.readFully(cdBuf);

        List<EntryMeta> list = new ArrayList<>(entryCount);
        int p = 0;
        for (int i = 0; i < entryCount; i++) {
            if (u32(cdBuf, p) != 0x02014b50L) {
                throw new IOException("Corrupt Central Directory at entry " + i);
            }
            EntryMeta e = new EntryMeta();
            e.versionMadeBy = u16(cdBuf, p + 4);
            e.versionNeeded = u16(cdBuf, p + 6);
            e.flags = u16(cdBuf, p + 8);
            e.method = u16(cdBuf, p + 10);
            e.dosTime = u16(cdBuf, p + 12);
            e.dosDate = u16(cdBuf, p + 14);
            e.crc = u32(cdBuf, p + 16);
            e.compSize = u32(cdBuf, p + 20);
            e.uncompSize = u32(cdBuf, p + 24);
            int nameLen = u16(cdBuf, p + 28);
            int extraLen = u16(cdBuf, p + 30);
            int commentLen = u16(cdBuf, p + 32);
            e.internalAttr = u16(cdBuf, p + 36);
            e.externalAttr = u32(cdBuf, p + 38);
            e.origLocalHeaderOff = u32(cdBuf, p + 42);
            e.nameBytes = new byte[nameLen];
            System.arraycopy(cdBuf, p + 46, e.nameBytes, 0, nameLen);
            e.name = new String(e.nameBytes, StandardCharsets.UTF_8);
            list.add(e);
            p += 46 + nameLen + extraLen + commentLen;
        }
        return list;
    }

    private static byte[] readBytes(RandomAccessFile raf, long off, int len) throws IOException {
        byte[] b = new byte[len];
        raf.seek(off);
        raf.readFully(b);
        return b;
    }

    private static byte[] inflateRaw(byte[] comp, int uncompLen) throws IOException {
        Inflater inf = new Inflater(true);
        try {
            inf.setInput(comp);
            byte[] out = new byte[uncompLen];
            int pos = 0;
            while (!inf.finished() && pos < uncompLen) {
                int n = inf.inflate(out, pos, uncompLen - pos);
                if (n == 0 && inf.needsInput()) break;
                pos += n;
            }
            if (pos != uncompLen) {
                throw new IOException("Inflate size mismatch: " + pos + " vs " + uncompLen);
            }
            return out;
        } catch (Exception e) {
            throw new IOException("Inflate failed", e);
        } finally {
            inf.end();
        }
    }

    private static byte[] deflateRaw(byte[] raw) {
        Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        try {
            def.setInput(raw);
            def.finish();
            ByteArrayOutputStream bos = new ByteArrayOutputStream(raw.length / 2);
            byte[] buf = new byte[65536];
            while (!def.finished()) {
                int n = def.deflate(buf);
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } finally {
            def.end();
        }
    }

    private static int u16(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] b, int o) {
        return ((long) (b[o] & 0xFF))
            | (((long) (b[o + 1] & 0xFF)) << 8)
            | (((long) (b[o + 2] & 0xFF)) << 16)
            | (((long) (b[o + 3] & 0xFF)) << 24);
    }

    private static void put16(byte[] b, int o, int v) {
        b[o] = (byte) (v & 0xFF);
        b[o + 1] = (byte) ((v >>> 8) & 0xFF);
    }

    private static void put32(byte[] b, int o, long v) {
        b[o] = (byte) (v & 0xFF);
        b[o + 1] = (byte) ((v >>> 8) & 0xFF);
        b[o + 2] = (byte) ((v >>> 16) & 0xFF);
        b[o + 3] = (byte) ((v >>> 24) & 0xFF);
    }
}
