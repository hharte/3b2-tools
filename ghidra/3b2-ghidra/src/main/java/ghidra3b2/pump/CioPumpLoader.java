/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright 2026 Howard M. Harte
 *
 * Ghidra loader for AT&T 3B2 Common I/O (CIO) feature-card 80186 pump
 * firmware images (/lib/pump/scsi1, scsi2, ports, ports.hpp, eports, ni, ctc).
 *
 * Format (SVR3.2 usr/src/cmd/pump/pump.c & SVR4.0 usr/src/cmd/pump/npump.c):
 *   - AT&T COFF with magic B16MAGIC (0502 / 0x0142) or X86MAGIC (0510 / 0x0148)
 *     (also accepts related Intel 16-bit COFF magics IAPX16/IAPX20/I286SMAGIC).
 *   - Cross-SGS images built on the big-endian WE 32100 3B2 carry big-endian
 *     COFF headers (F_AR32W) with little-endian 80186 section payloads;
 *     little-endian COFF headers (F_AR32WR) are also supported automatically.
 *   - Each loadable section is placed at its 20-bit physical card RAM address
 *     (s_paddr, 0x00000..0x1FFFF); zero-sized or non-loadable sections are
 *     skipped, and .bss sections (s_scnptr == 0) are zero-filled.
 *   - The ".start" section's s_paddr is the CIO FCF (Force Call to Function)
 *     entry point, invoked by the card ROM as CS = (paddr & 0xFFF00) >> 4,
 *     IP = paddr & 0xFF.
 *   - Creates card RAM gap blocks (IVT + unmapped SRAM), the 128 KB DPDRAM
 *     host window (0x80000-0x9FFFF), the card MMIO block (0xC0000-0xC00FF),
 *     and the relocated 80186 Peripheral Control Block (0xFF000-0xFF0FF).
 */
package ghidra3b2.pump;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;

public class CioPumpLoader extends AbstractProgramWrapperLoader {

    public static final String LOADER_NAME = "AT&T 3B2 CIO 80186 Pump Firmware (COFF)";

    private static final String LANGUAGE_ID = "x86:LE:16:Real Mode";
    private static final String COMPILER_SPEC_ID = "default";

    // AT&T SGS Intel 16-bit COFF magic numbers (octal in usr/src/head/filehdr.h).
    public static final int B16MAGIC   = 0x0142; // 0502: Basic-16 (primary pump magic)
    public static final int BTVMAGIC   = 0x0143; // 0503: Basic-16 with TV
    public static final int IAPX16     = 0x0144; // 0504: Intel iAPX 16-bit
    public static final int IAPX16TV   = 0x0145; // 0505: Intel iAPX 16-bit with TV
    public static final int IAPX20     = 0x0146; // 0506: Intel iAPX 20-bit
    public static final int IAPX20TV   = 0x0147; // 0507: Intel iAPX 20-bit with TV
    public static final int X86MAGIC   = 0x0148; // 0510: x86 (primary pump magic)
    public static final int XTVMAGIC   = 0x0149; // 0511: x86 with TV
    public static final int I286SMAGIC = 0x014A; // 0512: Intel 286 small model

    private static final int FILHSZ = 20;
    private static final int SCNHSZ = 40;
    private static final int SYMESZ = 18;

    // COFF section flags (usr/src/head/scnhdr.h).
    private static final int STYP_DSECT  = 0x0001;
    private static final int STYP_NOLOAD = 0x0002;
    private static final int STYP_TEXT   = 0x0020;
    private static final int STYP_DATA   = 0x0040;
    private static final int STYP_BSS    = 0x0080;
    private static final int STYP_INFO   = 0x0200;
    private static final int STYP_OVER   = 0x0400;
    private static final int STYP_LIB    = 0x0800;

    // COFF symbol storage classes.
    private static final int C_EXT  = 2;
    private static final int C_STAT = 3;

    // CIO 80186 feature-card physical memory layout.
    public static final long CARD_RAM_SIZE   = 0x20000L; // 128 KB card SRAM (0x00000-0x1FFFF)
    public static final long IVT_SIZE        = 0x00400L; // 80186 IVT (0x00000-0x003FF)
    public static final int  DPDRAM_SEG      = 0x8000;   // 128 KB DPDRAM window (0x80000-0x9FFFF)
    public static final long DPDRAM_SIZE     = 0x20000L;
    public static final int  MMIO_SEG        = 0xC000;   // Card peripheral + CIO MMIO (0xC0000)
    public static final long MMIO_SIZE       = 0x00100L;
    public static final int  PCB_SEG         = 0xFF00;   // Relocated 80186 PCB (0xFF000)
    public static final long PCB_SIZE        = 0x00100L;

    // Program property keys shared with CioPumpAnalyzer.
    public static final String PROP_CARD_TYPE     = "3B2.Pump.cardType";
    public static final String PROP_COFF_MAGIC    = "3B2.Pump.coffMagic";
    public static final String PROP_BIG_ENDIAN    = "3B2.Pump.bigEndianHeader";
    public static final String PROP_ENTRY_PADDR   = "3B2.Pump.entryPhysical";
    public static final String PROP_SECTION_COUNT = "3B2.Pump.sectionCount";

    public static final String CARD_SCSI1   = "SCSI1";
    public static final String CARD_SCSI2   = "SCSI2";
    public static final String CARD_PORTS   = "PORTS";
    public static final String CARD_EPORTS  = "EPORTS";
    public static final String CARD_NI      = "NI";
    public static final String CARD_CTC     = "CTC";
    public static final String CARD_GENERIC = "GENERIC";

    /** True if {@code program} was imported by this loader. */
    public static boolean isPumpProgram(Program program) {
        return LOADER_NAME.equals(program.getExecutableFormat());
    }

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public int getTierPriority() {
        // Above generic BinaryLoader (100) and default CoffLoader (50) for 16-bit pump COFF.
        return 45;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> out = new ArrayList<>();
        CoffHeader hdr = parseHeader(provider);
        if (hdr == null) {
            return out;
        }
        boolean preferred = (hdr.magic == B16MAGIC || hdr.magic == X86MAGIC);
        out.add(new LoadSpec(this, 0,
            new LanguageCompilerSpecPair(new LanguageID(LANGUAGE_ID),
                new CompilerSpecID(COMPILER_SPEC_ID)),
            preferred));
        return out;
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
            DomainObject domainObject, boolean isLoadIntoProgram, boolean mirrorFsLayout) {
        return super.getDefaultOptions(provider, loadSpec, domainObject, isLoadIntoProgram,
            mirrorFsLayout);
    }

    @Override
    protected void load(Program program, ImporterSettings settings)
            throws CancelledException, IOException {
        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();

        CoffHeader hdr = parseHeader(provider);
        if (hdr == null) {
            throw new IOException("File is not a valid AT&T 3B2 80186 CIO pump COFF image");
        }

        AddressFactory af = program.getAddressFactory();
        if (!(af.getDefaultAddressSpace() instanceof SegmentedAddressSpace)) {
            throw new IOException("CIO pump loader requires x86:LE:16:Real Mode segmented space");
        }
        SegmentedAddressSpace space = (SegmentedAddressSpace) af.getDefaultAddressSpace();

        List<CoffSection> sections = readSections(provider, hdr);
        FileBytes fileBytes =
            MemoryBlockUtils.createFileBytes(program, provider, settings.monitor());

        long startPaddr = -1L;
        List<long[]> loadedRanges = new ArrayList<>();

        for (CoffSection scn : sections) {
            settings.monitor().checkCancelled();

            if (".start".equals(scn.name)) {
                startPaddr = scn.paddr;
            }
            if (scn.size == 0 || !scn.isLoadable()) {
                continue;
            }
            if (scn.paddr < 0 || scn.paddr + scn.size > 0x100000L) {
                log.appendMsg(String.format(
                    "CIO Pump: skipping out-of-range section %s at 0x%05X (size 0x%X)",
                    scn.name, scn.paddr, scn.size));
                continue;
            }

            Address base = paddrToAddress(space, scn.paddr);
            boolean isExec = scn.isExecutable();
            boolean isWrite = true; // Card RAM is writable for downloaded code/data.
            String comment = String.format(
                "CIO pump COFF section %s (paddr=0x%05X, vaddr=0x%05X, flags=0x%04X)",
                scn.name, scn.paddr, scn.vaddr, scn.flags);

            try {
                if (scn.scnptr > 0 && scn.scnptr < provider.length()) {
                    long avail = Math.min(scn.size, provider.length() - scn.scnptr);
                    MemoryBlockUtils.createInitializedBlock(program, false,
                        scn.name, base, fileBytes, scn.scnptr, avail,
                        comment, "cio-pump", true, isWrite, isExec, log);
                    if (avail < scn.size) {
                        Address tailBase = paddrToAddress(space, scn.paddr + avail);
                        MemoryBlockUtils.createInitializedBlock(program, false,
                            scn.name + ".pad", tailBase, scn.size - avail,
                            "Zero-filled tail of " + scn.name, "cio-pump",
                            true, true, isExec, log);
                    }
                }
                else {
                    // npump.c zero-fills .bss sections before downloading.
                    MemoryBlockUtils.createInitializedBlock(program, false,
                        scn.name, base, scn.size,
                        comment + " [zero-filled]", "cio-pump",
                        true, true, isExec, log);
                }
                loadedRanges.add(new long[] { scn.paddr, scn.paddr + scn.size });
            }
            catch (Exception ex) {
                log.appendMsg(String.format(
                    "CIO Pump: failed to map section %s at 0x%05X: %s",
                    scn.name, scn.paddr, ex.getMessage()));
            }
        }

        // Fallback to aouthdr entry point if no ".start" section was present.
        if (startPaddr < 0 && hdr.opthdr >= 28 && provider.length() >= FILHSZ + 20) {
            long aoutEntry = readU32(provider, FILHSZ + 16, hdr.bigEndian);
            if (aoutEntry >= 0 && aoutEntry < CARD_RAM_SIZE) {
                startPaddr = aoutEntry;
            }
        }

        // Fill unmapped gaps in 128 KB card SRAM (0x00000-0x1FFFF) including IVT.
        createCardRamGaps(program, space, loadedRanges, log);

        // Create card hardware windows: DPDRAM (0x80000), CIO/SCSI MMIO (0xC0000), 80186 PCB (0xFF000).
        createVolatileBlock(program, space.getAddress(DPDRAM_SEG, 0), DPDRAM_SIZE,
            "DPDRAM_WINDOW",
            "128 KB dual-port DRAM window into 3B2 main memory (paged by 0x482 / 0xC0082)",
            log);
        createVolatileBlock(program, space.getAddress(MMIO_SEG, 0), MMIO_SIZE,
            "CIO_MMIO",
            "CIO card peripheral MMIO (0xC0000-0xC001F NCR 5385/5386; 0xC0080-0xC008F CIO bus)",
            log);
        createVolatileBlock(program, space.getAddress(PCB_SEG, 0), PCB_SIZE,
            "I80186_PCB",
            "Intel 80186 Peripheral Control Block (relocated to 0xFF000-0xFF0FF)",
            log);

        // Load COFF symbol table if present (unstripped pump images).
        int symLoaded = loadCoffSymbols(program, space, provider, hdr, sections, log);

        // Register FCF entry point.
        if (startPaddr >= 0) {
            Address entryAddr = fcfAddress(space, startPaddr);
            SymbolTable st = program.getSymbolTable();
            st.addExternalEntryPoint(entryAddr);
            try {
                st.createLabel(entryAddr, "pump_entry", SourceType.IMPORTED);
            }
            catch (InvalidInputException ignored) {
            }
        }

        String cardType = detectCardType(provider);
        Options props = program.getOptions(Program.PROGRAM_INFO);
        props.setString(PROP_CARD_TYPE, cardType);
        props.setInt(PROP_COFF_MAGIC, hdr.magic);
        props.setBoolean(PROP_BIG_ENDIAN, hdr.bigEndian);
        props.setLong(PROP_ENTRY_PADDR, startPaddr);
        props.setInt(PROP_SECTION_COUNT, sections.size());

        log.appendMsg(String.format(
            "AT&T 3B2 CIO Pump: card=%s magic=0%o (%s) sections=%d symbols=%d entry=0x%05X",
            cardType, hdr.magic, hdr.bigEndian ? "BE-hdr" : "LE-hdr",
            sections.size(), symLoaded, startPaddr >= 0 ? startPaddr : 0L));
    }

    /**
     * Converts a 20-bit physical address to a segmented x86 Real Mode address
     * using the card ROM's FCF rule: CS = (paddr & 0xFFF00) >> 4, IP = paddr & 0xFF.
     */
    public static Address fcfAddress(SegmentedAddressSpace space, long paddr) {
        int seg = (int) ((paddr & 0xFFF00L) >> 4);
        int off = (int) (paddr & 0xFFL);
        return space.getAddress(seg, off);
    }

    /**
     * Converts a 20-bit physical address to a normalized paragraph-aligned
     * segmented address: seg = (paddr >> 4) & 0xFFFF, off = paddr & 0xF.
     */
    public static Address paddrToAddress(SegmentedAddressSpace space, long paddr) {
        int seg = (int) ((paddr >> 4) & 0xFFFFL);
        int off = (int) (paddr & 0xFL);
        return space.getAddress(seg, off);
    }

    private static void createCardRamGaps(Program program, SegmentedAddressSpace space,
            List<long[]> loadedRanges, MessageLog log) {
        loadedRanges.sort(Comparator.comparingLong(a -> a[0]));

        // Merge overlapping/adjacent loaded ranges within [0, CARD_RAM_SIZE).
        List<long[]> merged = new ArrayList<>();
        for (long[] r : loadedRanges) {
            long lo = Math.max(0L, r[0]);
            long hi = Math.min(CARD_RAM_SIZE, r[1]);
            if (hi <= lo) {
                continue;
            }
            if (merged.isEmpty() || lo > merged.get(merged.size() - 1)[1]) {
                merged.add(new long[] { lo, hi });
            }
            else {
                merged.get(merged.size() - 1)[1] =
                    Math.max(merged.get(merged.size() - 1)[1], hi);
            }
        }

        // Create gap blocks; split out 0x00000-0x003FF as CARD_IVT if free.
        long cursor = 0L;
        int gapIdx = 0;
        for (long[] r : merged) {
            if (cursor < r[0]) {
                gapIdx = emitRamGap(program, space, cursor, r[0], gapIdx, log);
            }
            cursor = Math.max(cursor, r[1]);
        }
        if (cursor < CARD_RAM_SIZE) {
            emitRamGap(program, space, cursor, CARD_RAM_SIZE, gapIdx, log);
        }
    }

    private static int emitRamGap(Program program, SegmentedAddressSpace space,
            long start, long end, int gapIdx, MessageLog log) {
        long cur = start;
        if (cur == 0L && end >= IVT_SIZE) {
            createUninitializedRam(program, space.getAddress(0, 0), IVT_SIZE,
                "CARD_IVT", "80186 Interrupt Vector Table (0x00000-0x003FF)", log);
            cur = IVT_SIZE;
        }
        if (cur < end) {
            String name = (gapIdx == 0) ? "CARD_RAM" : ("CARD_RAM_" + gapIdx);
            createUninitializedRam(program, paddrToAddress(space, cur), end - cur,
                name,
                String.format("Unmapped CIO card SRAM (0x%05X-0x%05X)", cur, end - 1),
                log);
            gapIdx++;
        }
        return gapIdx;
    }

    private static void createUninitializedRam(Program program, Address start, long length,
            String name, String comment, MessageLog log) {
        try {
            MemoryBlockUtils.createUninitializedBlock(program, false,
                name, start, length, comment, "cio-pump", true, true, false, log);
        }
        catch (Exception ex) {
            log.appendMsg("CIO Pump: skipped RAM block " + name + ": " + ex.getMessage());
        }
    }

    private static void createVolatileBlock(Program program, Address start, long length,
            String name, String comment, MessageLog log) {
        try {
            MemoryBlock blk = MemoryBlockUtils.createUninitializedBlock(program, false,
                name, start, length, comment, "cio-pump", true, true, false, log);
            if (blk != null) {
                blk.setVolatile(true);
            }
        }
        catch (Exception ex) {
            log.appendMsg("CIO Pump: skipped MMIO block " + name + ": " + ex.getMessage());
        }
    }

    private static int loadCoffSymbols(Program program, SegmentedAddressSpace space,
            ByteProvider provider, CoffHeader hdr, List<CoffSection> sections, MessageLog log) {
        if (hdr.symptr <= 0 || hdr.nsyms <= 0) {
            return 0;
        }
        long symTableEnd = hdr.symptr + (hdr.nsyms * SYMESZ);
        try {
            if (symTableEnd > provider.length()) {
                return 0;
            }
        }
        catch (IOException ex) {
            return 0;
        }

        // String table immediately follows the symbol table (starts with 4-byte length).
        long strTabOff = symTableEnd;
        long strTabLen = 0;
        try {
            if (strTabOff + 4 <= provider.length()) {
                strTabLen = readU32(provider, strTabOff, hdr.bigEndian);
                if (strTabLen < 4 || strTabOff + strTabLen > provider.length()) {
                    strTabLen = 0;
                }
            }
        }
        catch (IOException ignored) {
            strTabLen = 0;
        }

        SymbolTable st = program.getSymbolTable();
        int count = 0;
        try {
            for (long i = 0; i < hdr.nsyms; i++) {
                long off = hdr.symptr + i * SYMESZ;
                long zeroes = readU32(provider, off, hdr.bigEndian);
                String name;
                if (zeroes == 0) {
                    long strOff = readU32(provider, off + 4, hdr.bigEndian);
                    name = readCString(provider, strTabOff, strTabLen, strOff);
                }
                else {
                    name = readFixedName(provider, off, 8);
                }
                long value = readU32(provider, off + 8, hdr.bigEndian);
                short scnum = (short) readU16(provider, off + 12, hdr.bigEndian);
                int sclass = provider.readByte(off + 16) & 0xFF;
                int numaux = provider.readByte(off + 17) & 0xFF;
                i += numaux;

                if (name == null || name.isEmpty() || name.startsWith(".")) {
                    continue;
                }
                if ((sclass != C_EXT && sclass != C_STAT) || scnum <= 0 || scnum > sections.size()) {
                    continue;
                }
                if (value >= 0 && value < CARD_RAM_SIZE) {
                    Address addr = paddrToAddress(space, value);
                    try {
                        st.createLabel(addr, name, SourceType.IMPORTED);
                        count++;
                    }
                    catch (InvalidInputException ignored) {
                    }
                }
            }
        }
        catch (IOException ex) {
            log.appendMsg("CIO Pump: COFF symbol table read stopped: " + ex.getMessage());
        }
        return count;
    }

    private static String detectCardType(ByteProvider provider) {
        String name = provider.getName();
        String lower = (name != null) ? name.toLowerCase() : "";
        if (lower.contains("scsi1")) {
            return CARD_SCSI1;
        }
        if (lower.contains("scsi2")) {
            return CARD_SCSI2;
        }
        if (lower.contains("eports") || lower.equals("ep")) {
            return CARD_EPORTS;
        }
        if (lower.contains("ports")) {
            return CARD_PORTS;
        }
        if (lower.equals("ni") || lower.startsWith("ni.") || lower.contains("emd")) {
            return CARD_NI;
        }
        if (lower.contains("ctc") || lower.contains("qictape")) {
            return CARD_CTC;
        }

        // Fallback: scan up to first 64 KB for known firmware version banners.
        try {
            int scanLen = (int) Math.min(provider.length(), 65536L);
            String ascii = new String(provider.readBytes(0, scanLen), StandardCharsets.ISO_8859_1);
            if (ascii.contains("SCSI RAM1")) {
                return CARD_SCSI1;
            }
            if (ascii.contains("SCSI RAM3") || ascii.contains("SCSI RAM2")) {
                return CARD_SCSI2;
            }
        }
        catch (IOException ignored) {
        }
        return CARD_GENERIC;
    }

    private static boolean isSupportedMagic(int magic) {
        return magic == B16MAGIC || magic == BTVMAGIC
            || magic == IAPX16 || magic == IAPX16TV
            || magic == IAPX20 || magic == IAPX20TV
            || magic == X86MAGIC || magic == XTVMAGIC
            || magic == I286SMAGIC;
    }

    private static CoffHeader parseHeader(ByteProvider provider) throws IOException {
        if (provider.length() < FILHSZ + SCNHSZ) {
            return null;
        }
        int magicBE = readU16(provider, 0, true);
        int magicLE = readU16(provider, 0, false);

        boolean bigEndian;
        int magic;
        if (isSupportedMagic(magicBE)) {
            bigEndian = true;
            magic = magicBE;
        }
        else if (isSupportedMagic(magicLE)) {
            bigEndian = false;
            magic = magicLE;
        }
        else {
            return null;
        }

        int nscns = readU16(provider, 2, bigEndian);
        long timdat = readU32(provider, 4, bigEndian);
        long symptr = readU32(provider, 8, bigEndian);
        long nsyms = readU32(provider, 12, bigEndian);
        int opthdr = readU16(provider, 16, bigEndian);
        int flags = readU16(provider, 18, bigEndian);

        if (nscns <= 0 || nscns > 64) {
            return null;
        }
        long scnTableEnd = (long) FILHSZ + opthdr + ((long) nscns * SCNHSZ);
        if (scnTableEnd > provider.length()) {
            return null;
        }
        return new CoffHeader(magic, bigEndian, nscns, timdat, symptr, nsyms, opthdr, flags);
    }

    private static List<CoffSection> readSections(ByteProvider provider, CoffHeader hdr)
            throws IOException {
        List<CoffSection> list = new ArrayList<>(hdr.nscns);
        long base = (long) FILHSZ + hdr.opthdr;
        for (int i = 0; i < hdr.nscns; i++) {
            long off = base + ((long) i * SCNHSZ);
            String name = readFixedName(provider, off, 8);
            long paddr = readU32(provider, off + 8, hdr.bigEndian);
            long vaddr = readU32(provider, off + 12, hdr.bigEndian);
            long size = readU32(provider, off + 16, hdr.bigEndian);
            long scnptr = readU32(provider, off + 20, hdr.bigEndian);
            int flags = (int) readU32(provider, off + 36, hdr.bigEndian);
            list.add(new CoffSection(name, paddr, vaddr, size, scnptr, flags));
        }
        return list;
    }

    private static int readU16(ByteProvider provider, long offset, boolean bigEndian)
            throws IOException {
        int b0 = provider.readByte(offset) & 0xFF;
        int b1 = provider.readByte(offset + 1) & 0xFF;
        return bigEndian ? ((b0 << 8) | b1) : ((b1 << 8) | b0);
    }

    private static long readU32(ByteProvider provider, long offset, boolean bigEndian)
            throws IOException {
        long b0 = provider.readByte(offset) & 0xFFL;
        long b1 = provider.readByte(offset + 1) & 0xFFL;
        long b2 = provider.readByte(offset + 2) & 0xFFL;
        long b3 = provider.readByte(offset + 3) & 0xFFL;
        return bigEndian
            ? ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
            : ((b3 << 24) | (b2 << 16) | (b1 << 8) | b0);
    }

    private static String readFixedName(ByteProvider provider, long offset, int maxLen)
            throws IOException {
        byte[] raw = provider.readBytes(offset, maxLen);
        int len = 0;
        while (len < raw.length && raw[len] != 0) {
            len++;
        }
        return new String(raw, 0, len, StandardCharsets.US_ASCII);
    }

    private static String readCString(ByteProvider provider, long strTabOff, long strTabLen,
            long relOff) throws IOException {
        if (strTabLen <= 0 || relOff < 4 || relOff >= strTabLen) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        long pos = strTabOff + relOff;
        long end = Math.min(provider.length(), strTabOff + strTabLen);
        while (pos < end && sb.length() < 256) {
            int ch = provider.readByte(pos++) & 0xFF;
            if (ch == 0) {
                break;
            }
            sb.append((char) ch);
        }
        return sb.toString();
    }

    private static final class CoffHeader {
        final int magic;
        final boolean bigEndian;
        final int nscns;
        final long timdat;
        final long symptr;
        final long nsyms;
        final int opthdr;
        final int flags;

        CoffHeader(int magic, boolean bigEndian, int nscns, long timdat,
                long symptr, long nsyms, int opthdr, int flags) {
            this.magic = magic;
            this.bigEndian = bigEndian;
            this.nscns = nscns;
            this.timdat = timdat;
            this.symptr = symptr;
            this.nsyms = nsyms;
            this.opthdr = opthdr;
            this.flags = flags;
        }
    }

    private static final class CoffSection {
        final String name;
        final long paddr;
        final long vaddr;
        final long size;
        final long scnptr;
        final int flags;

        CoffSection(String name, long paddr, long vaddr, long size, long scnptr, int flags) {
            this.name = name;
            this.paddr = paddr;
            this.vaddr = vaddr;
            this.size = size;
            this.scnptr = scnptr;
            this.flags = flags;
        }

        boolean isLoadable() {
            if ((flags & (STYP_DSECT | STYP_NOLOAD | STYP_INFO | STYP_OVER | STYP_LIB)) != 0) {
                return false;
            }
            return !".comment".equals(name);
        }

        boolean isExecutable() {
            return (flags & STYP_TEXT) != 0
                || ".text".equals(name)
                || ".start".equals(name)
                || (flags == 0 && !".data".equals(name) && !".bss".equals(name));
        }
    }
}
