/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright 2026 Howard M. Harte */
package ghidra3b2;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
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
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;

/**
 * Ghidra loader for AT&amp;T 3B2 WE 32100 / WE 32200 COFF executables,
 * relocatable objects, and {@code mkboot} kernel/driver objects.
 *
 * <p>Recognizes big-endian WE 32100 COFF magic numbers:
 * <ul>
 *   <li>{@code 0x0170} ({@code M32MAGIC} / {@code FBOMAGIC})</li>
 *   <li>{@code 0x0171} ({@code M32TVMAGIC} / {@code RBOMAGIC})</li>
 * </ul>
 */
public class We32CoffLoader extends AbstractProgramWrapperLoader {

	public static final String LOADER_NAME = "AT&T 3B2 WE 32100 COFF";

	public static final int M32MAGIC = 0x0170;
	public static final int M32TVMAGIC = 0x0171;

	private static final String LANG_WE32100 = "WE32100:BE:32:default";
	private static final String LANG_WE32200 = "WE32200:BE:32:default";
	private static final String CSPEC_DEFAULT = "default";

	private static final int FILHDR_SIZE = 20;
	private static final int AOUTHDR_SIZE = 28;
	private static final int SCNHDR_SIZE = 40;
	private static final int SYMENT_SIZE = 18;

	// COFF section flags
	private static final int STYP_NOLOAD = 0x0002;
	private static final int STYP_TEXT   = 0x0020;
	private static final int STYP_DATA   = 0x0040;
	private static final int STYP_BSS    = 0x0080;
	private static final int STYP_INFO   = 0x0200;
	private static final int STYP_LIB    = 0x0800;

	// COFF symbol storage classes
	private static final int C_EXT   = 2;
	private static final int C_STAT  = 3;
	private static final int C_LABEL = 6;

	// COFF derived type: function (DT_FCN = 2 in bits 5:4)
	private static final int DT_FCN_MASK = 0x0030;
	private static final int DT_FCN_VAL  = 0x0020;

	@Override
	public String getName() {
		return LOADER_NAME;
	}

	@Override
	public int getTierPriority() {
		return 50;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (provider.length() < FILHDR_SIZE) {
			return specs;
		}
		BinaryReader reader = new BinaryReader(provider, false); // big-endian
		int magic = reader.readUnsignedShort(0);
		if (magic != M32MAGIC && magic != M32TVMAGIC) {
			return specs;
		}
		int nscns = reader.readUnsignedShort(2);
		int opthdr = reader.readUnsignedShort(16);
		if (nscns == 0 || (long) FILHDR_SIZE + opthdr + (long) nscns * SCNHDR_SIZE > provider.length()) {
			return specs;
		}

		specs.add(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair(new LanguageID(LANG_WE32100), new CompilerSpecID(CSPEC_DEFAULT)),
			true));
		specs.add(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair(new LanguageID(LANG_WE32200), new CompilerSpecID(CSPEC_DEFAULT)),
			false));
		return specs;
	}

	private static final class CoffSection {
		String name;
		long paddr;
		long vaddr;
		long size;
		long scnptr;
		int flags;
		long loadedAddr;
		boolean loaded;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		BinaryReader reader = new BinaryReader(provider, false); // big-endian

		int magic = reader.readUnsignedShort(0);
		int nscns = reader.readUnsignedShort(2);
		long symptr = reader.readUnsignedInt(8);
		long nsyms = reader.readUnsignedInt(12);
		int opthdr = reader.readUnsignedShort(16);
		int fflags = reader.readUnsignedShort(18);

		long entryPoint = 0;
		boolean hasEntry = false;
		if (opthdr >= AOUTHDR_SIZE) {
			entryPoint = reader.readUnsignedInt(FILHDR_SIZE + 16);
			hasEntry = true;
		}

		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, settings.monitor());

		List<CoffSection> sections = new ArrayList<>(nscns);
		long scnOff = (long) FILHDR_SIZE + opthdr;
		for (int i = 0; i < nscns; i++) {
			CoffSection s = new CoffSection();
			byte[] rawName = reader.readByteArray(scnOff, 8);
			s.name = trimNullString(rawName);
			s.paddr = reader.readUnsignedInt(scnOff + 8);
			s.vaddr = reader.readUnsignedInt(scnOff + 12);
			s.size = reader.readUnsignedInt(scnOff + 16);
			s.scnptr = reader.readUnsignedInt(scnOff + 20);
			s.flags = reader.readInt(scnOff + 36);
			sections.add(s);
			scnOff += SCNHDR_SIZE;
		}

		// Detect relocatable / mkboot object files where multiple sections have vaddr == 0
		int zeroVaddrCount = 0;
		for (CoffSection s : sections) {
			if (s.size > 0 && s.vaddr == 0 && (s.flags & (STYP_INFO | STYP_NOLOAD)) == 0) {
				zeroVaddrCount++;
			}
		}
		boolean relocatableLayout = (opthdr == 0 && zeroVaddrCount > 1);
		long nextRelocAddr = 0x00001000L;

		for (CoffSection s : sections) {
			settings.monitor().checkCancelled();
			if (s.size == 0) {
				continue;
			}
			// Skip .comment / INFO sections unless they are .lib
			if ((s.flags & STYP_INFO) != 0 && !".lib".equals(s.name)) {
				continue;
			}
			if ((s.flags & STYP_NOLOAD) != 0) {
				continue;
			}

			long loadAddr = s.vaddr;
			if (relocatableLayout && loadAddr == 0) {
				loadAddr = alignUp(nextRelocAddr, 16);
				nextRelocAddr = loadAddr + s.size;
			}
			else if (".lib".equals(s.name) && loadAddr == 0) {
				// Place .lib metadata block out of the way of code/data
				loadAddr = alignUp(Math.max(nextRelocAddr, 0x0FF00000L), 16);
				nextRelocAddr = loadAddr + s.size;
			}
			s.loadedAddr = loadAddr;

			boolean isText = (s.flags & STYP_TEXT) != 0
				|| ".text".equals(s.name)
				|| ".init".equals(s.name);
			boolean isBss = (s.flags & STYP_BSS) != 0
				|| ".bss".equals(s.name)
				|| s.scnptr == 0;
			boolean isLib = (s.flags & STYP_LIB) != 0 || ".lib".equals(s.name);
			boolean isData = (s.flags & STYP_DATA) != 0 || ".data".equals(s.name);

			boolean read = true;
			boolean write = isData || isBss;
			boolean exec = isText && !isLib;

			Address addr = space.getAddress(loadAddr);
			String blockName = s.name.isEmpty() ? ("SCN_" + Long.toHexString(loadAddr)) : s.name;
			try {
				if (isBss) {
					MemoryBlockUtils.createUninitializedBlock(program, false, blockName,
						addr, s.size, "WE 32100 COFF " + blockName, "we32coff",
						read, write, exec, settings.log());
				}
				else {
					long avail = Math.min(s.size, Math.max(0L, provider.length() - s.scnptr));
					if (avail > 0) {
						MemoryBlockUtils.createInitializedBlock(program, false, blockName,
							addr, fileBytes, s.scnptr, avail,
							"WE 32100 COFF " + blockName, "we32coff",
							read, write, exec, settings.log());
					}
				}
				s.loaded = true;
			}
			catch (Exception e) {
				settings.log().appendMsg(
					"Skipping COFF section " + blockName + " at " + addr + ": " + e.getMessage());
			}
		}

		if (hasEntry && entryPoint != 0) {
			Address entryAddr = space.getAddress(entryPoint);
			SymbolTable st = program.getSymbolTable();
			try {
				st.addExternalEntryPoint(entryAddr);
				st.createLabel(entryAddr, "_start", SourceType.IMPORTED);
			}
			catch (Exception e) {
				settings.log().appendMsg("Could not mark entry point " + entryAddr + ": " + e.getMessage());
			}
		}

		// Load COFF symbol table
		if (symptr > 0 && nsyms > 0 && symptr + nsyms * SYMENT_SIZE <= provider.length()) {
			loadSymbols(program, reader, provider.length(), symptr, nsyms, sections, space, settings);
		}

		settings.log().appendMsg(String.format(
			"Loaded WE 32100 COFF (magic=0x%04X, sections=%d, syms=%d, flags=0x%04X)",
			magic, nscns, nsyms, fflags));
	}

	private void loadSymbols(Program program, BinaryReader reader, long fileLen,
			long symptr, long nsyms, List<CoffSection> sections,
			AddressSpace space, ImporterSettings settings)
			throws CancelledException, IOException {
		long strtabOff = symptr + nsyms * SYMENT_SIZE;
		long strtabSize = 0;
		if (strtabOff + 4 <= fileLen) {
			strtabSize = reader.readUnsignedInt(strtabOff);
		}

		SymbolTable st = program.getSymbolTable();
		long i = 0;
		while (i < nsyms) {
			settings.monitor().checkCancelled();
			long off = symptr + i * SYMENT_SIZE;
			int zeroCheck = reader.readInt(off);
			String name;
			if (zeroCheck == 0) {
				long strOff = reader.readUnsignedInt(off + 4);
				if (strOff >= 4 && strOff < strtabSize && strtabOff + strOff < fileLen) {
					name = reader.readAsciiString(strtabOff + strOff);
				}
				else {
					name = "";
				}
			}
			else {
				name = trimNullString(reader.readByteArray(off, 8));
			}

			long value = reader.readUnsignedInt(off + 8);
			short scnum = reader.readShort(off + 12);
			int type = reader.readUnsignedShort(off + 14);
			int sclass = reader.readUnsignedByte(off + 16);
			int numaux = reader.readUnsignedByte(off + 17);

			i += 1L + numaux;

			if (name.isEmpty() || scnum <= 0 || scnum > sections.size()) {
				continue;
			}
			if (sclass != C_EXT && sclass != C_STAT && sclass != C_LABEL) {
				continue;
			}
			// Skip compiler section/file markers like .text, .data, .bss
			if (name.startsWith(".")) {
				continue;
			}

			CoffSection sec = sections.get(scnum - 1);
			if (!sec.loaded) {
				continue;
			}
			long symAddrVal = sec.loadedAddr + (value - sec.vaddr);
			Address symAddr = space.getAddress(symAddrVal);
			try {
				st.createLabel(symAddr, name, SourceType.IMPORTED);
				if ((type & DT_FCN_MASK) == DT_FCN_VAL
						|| (sclass == C_EXT && (sec.flags & STYP_TEXT) != 0)) {
					st.addExternalEntryPoint(symAddr);
				}
			}
			catch (Exception e) {
				// Ignore duplicate or invalid symbol names
			}
		}
	}

	private static String trimNullString(byte[] bytes) {
		int len = 0;
		while (len < bytes.length && bytes[len] != 0) {
			len++;
		}
		return new String(bytes, 0, len, StandardCharsets.ISO_8859_1).trim();
	}

	private static long alignUp(long val, long align) {
		return (val + align - 1) & ~(align - 1);
	}
}
