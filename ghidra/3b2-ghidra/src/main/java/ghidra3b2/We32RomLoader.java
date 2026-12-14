/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright 2026 Howard M. Harte */
package ghidra3b2;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;

/**
 * Ghidra loader for AT&amp;T 3B2/400 (Rev 2, 32 KB / 64 KB) and 3B2/700
 * (Rev 3, 128 KB) boot ROM images.
 *
 * <p>Maps the ROM at physical {@code 0x00000000}, creates the appropriate
 * system-board MMIO blocks (MMU, CSR/CSER, timers, DUART, DMAC, NVRAM, TOD,
 * disk/floppy controllers, memory sizing/fault registers), maps main RAM at
 * {@code 0x02000000}, and seeds the reset entry point from the WE 32100/32200
 * reset PCB pointer at {@code 0x00000080}.
 */
public class We32RomLoader extends AbstractProgramWrapperLoader {

	public static final String LOADER_NAME = "AT&T 3B2 Boot ROM";

	private static final String LANG_WE32100 = "WE32100:BE:32:default";
	private static final String LANG_WE32200 = "WE32200:BE:32:default";
	private static final String CSPEC_DEFAULT = "default";

	private static final long ROM_32K  = 32L * 1024L;
	private static final long ROM_64K  = 64L * 1024L;
	private static final long ROM_128K = 128L * 1024L;

	private static final long RESET_PCB_PTR_ADDR = 0x00000080L;

	@Override
	public String getName() {
		return LOADER_NAME;
	}

	@Override
	public int getTierPriority() {
		return 65;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		long len = provider.length();
		if (len != ROM_32K && len != ROM_64K && len != ROM_128K) {
			return specs;
		}
		BinaryReader reader = new BinaryReader(provider, false); // big-endian
		int magic = reader.readUnsignedShort(0);
		if (magic == We32CoffLoader.M32MAGIC || magic == We32CoffLoader.M32TVMAGIC) {
			return specs;
		}

		long resetPcbPtr = reader.readUnsignedInt(RESET_PCB_PTR_ADDR);
		boolean plausibleReset = (resetPcbPtr != 0L)
			&& ((resetPcbPtr & 3L) == 0L)
			&& (resetPcbPtr < 0x06000000L);

		boolean isRev3 = (len == ROM_128K);
		specs.add(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair(new LanguageID(LANG_WE32100), new CompilerSpecID(CSPEC_DEFAULT)),
			plausibleReset && !isRev3));
		specs.add(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair(new LanguageID(LANG_WE32200), new CompilerSpecID(CSPEC_DEFAULT)),
			plausibleReset && isRev3));
		return specs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		long romLen = provider.length();
		boolean isRev3 = (romLen == ROM_128K)
			|| LANG_WE32200.equals(program.getLanguageID().getIdAsString());

		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, settings.monitor());

		try {
			MemoryBlockUtils.createInitializedBlock(program, false, "ROM",
				space.getAddress(0x00000000L), fileBytes, 0L, romLen,
				isRev3 ? "3B2/700 Rev 3 Boot ROM" : "3B2/400 Rev 2 Boot ROM",
				"we32rom", true, false, true, settings.log());
		}
		catch (Exception e) {
			throw new IOException("Failed to map ROM block: " + e.getMessage(), e);
		}

		if (isRev3) {
			createRev3MmioBlocks(program, space, settings);
		}
		else {
			createRev2MmioBlocks(program, space, settings);
		}

		// Map main memory window at 0x02000000
		long ramSize = isRev3 ? (16L * 1024L * 1024L) : (4L * 1024L * 1024L);
		try {
			MemoryBlockUtils.createUninitializedBlock(program, false, "MAIN_RAM",
				space.getAddress(0x02000000L), ramSize,
				isRev3 ? "3B2/700 Main RAM" : "3B2/400 Main RAM",
				"we32rom", true, true, true, settings.log());
		}
		catch (Exception e) {
			settings.log().appendMsg("Could not create MAIN_RAM block: " + e.getMessage());
		}

		// Seed reset PCB and entry point from physical 0x00000080
		BinaryReader reader = new BinaryReader(provider, false);
		long resetPcbPtr = reader.readUnsignedInt(RESET_PCB_PTR_ADDR);
		SymbolTable st = program.getSymbolTable();
		try {
			st.createLabel(space.getAddress(RESET_PCB_PTR_ADDR), "RESET_PCB_PTR", SourceType.IMPORTED);
			if (resetPcbPtr >= 0 && resetPcbPtr + 12 <= romLen && (resetPcbPtr & 3L) == 0) {
				st.createLabel(space.getAddress(resetPcbPtr), "RESET_PCB", SourceType.IMPORTED);
				long initialPc = reader.readUnsignedInt(resetPcbPtr + 4);
				if (initialPc > 0 && initialPc < romLen) {
					Address entryAddr = space.getAddress(initialPc);
					st.createLabel(entryAddr, "_reset_entry", SourceType.IMPORTED);
					st.addExternalEntryPoint(entryAddr);
				}
			}
		}
		catch (Exception e) {
			settings.log().appendMsg("Could not seed reset entry point: " + e.getMessage());
		}

		settings.log().appendMsg(String.format(
			"Loaded %s (%d KB, reset PCB=0x%08X)",
			isRev3 ? "3B2/700 Rev 3 Boot ROM" : "3B2/400 Rev 2 Boot ROM",
			romLen / 1024, resetPcbPtr));
	}

	private void createRev2MmioBlocks(Program program, AddressSpace space, ImporterSettings settings) {
		addMmio(program, space, "MMU_WE32101",     0x00040000L, 0x1000L, "WE 32101 MMU", settings);
		addMmio(program, space, "TOD_MM58174",     0x00041000L, 0x1000L, "MM58174 Time-of-Day clock", settings);
		addMmio(program, space, "TIMER_8253",      0x00042000L, 0x1000L, "Intel 8253 timer and periodic IRQ clear", settings);
		addMmio(program, space, "NVRAM",           0x00043000L, 0x1000L, "1K x 4-bit NVRAM", settings);
		addMmio(program, space, "CSR",             0x00044000L, 0x1000L, "16-bit Control/Status Register", settings);
		addMmio(program, space, "DMA_PAGE_HD",     0x00045000L, 0x1000L, "DMA page register 1 (hard disk)", settings);
		addMmio(program, space, "DMA_PAGE_DUARTA", 0x00046000L, 0x1000L, "DMA page register 2 (DUART A)", settings);
		addMmio(program, space, "DMA_PAGE_DUARTB", 0x00047000L, 0x1000L, "DMA page register 3 (DUART B)", settings);
		addMmio(program, space, "DMAC_AM9517",     0x00048000L, 0x1000L, "AM9517 DMA controller", settings);
		addMmio(program, space, "DUART_SCN2681",   0x00049000L, 0x1000L, "SCN2681 DUART and DMA IRQ clear", settings);
		addMmio(program, space, "HDC_UPD7261",     0x0004A000L, 0x1000L, "NEC uPD7261 hard-disk controller", settings);
		addMmio(program, space, "MEM_SIZE",        0x0004C000L, 0x1000L, "Memory size register", settings);
		addMmio(program, space, "FDC_WD2797",      0x0004D000L, 0x1000L, "WD2797 floppy controller", settings);
		addMmio(program, space, "DMA_PAGE_FD",     0x0004E000L, 0x1000L, "DMA page register 4 (floppy)", settings);
	}

	private void createRev3MmioBlocks(Program program, AddressSpace space, ImporterSettings settings) {
		addMmio(program, space, "FLOPPY_CTRL",     0x00040000L, 0x1000L, "Floppy control register (0x40003)", settings);
		addMmio(program, space, "TIMER_82C54",     0x00041000L, 0x1000L, "Intel 82C54 timer", settings);
		addMmio(program, space, "NVRAM",           0x00042000L, 0x2000L, "2K x 8-bit NVRAM (word-strided)", settings);
		addMmio(program, space, "CSER",            0x00044000L, 0x1000L, "32-bit Control/Status/Error Register", settings);
		addMmio(program, space, "DMA_PAGE_FD",     0x00045000L, 0x1000L, "DMA page register (floppy)", settings);
		addMmio(program, space, "DMA_PAGE_DUARTA", 0x00046000L, 0x1000L, "DMA page register (DUART A)", settings);
		addMmio(program, space, "DMA_PAGE_DUARTB", 0x00047000L, 0x1000L, "DMA page register (DUART B)", settings);
		addMmio(program, space, "DMAC_AM9517",     0x00048000L, 0x1000L, "AM9517 DMA controller", settings);
		addMmio(program, space, "DUART_SCN2681",   0x00049000L, 0x1000L, "SCN2681 DUART", settings);
		addMmio(program, space, "FDC_FD1793",      0x0004A000L, 0x1000L, "FD1793 floppy controller", settings);
		addMmio(program, space, "FAULT_REG1",      0x0004C000L, 0x1000L, "Memory fault register 1", settings);
		addMmio(program, space, "FAULT_REG2",      0x0004D000L, 0x1000L, "Memory fault register 2", settings);
		addMmio(program, space, "TOD_MM58274",     0x0004E000L, 0x1000L, "MM58274 Time-of-Day clock", settings);
		addMmio(program, space, "MMU_WE32201",     0x0004F000L, 0x1000L, "WE 32201 / WE 32101 MMU", settings);
	}

	private void addMmio(Program program, AddressSpace space, String name,
			long addr, long size, String comment, ImporterSettings settings) {
		try {
			MemoryBlock blk = MemoryBlockUtils.createUninitializedBlock(program, false, name,
				space.getAddress(addr), size, comment, "we32rom",
				true, true, false, settings.log());
			if (blk != null) {
				blk.setVolatile(true);
			}
		}
		catch (Exception e) {
			settings.log().appendMsg("Could not create MMIO block " + name + ": " + e.getMessage());
		}
	}
}
