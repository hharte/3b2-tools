// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Howard M. Harte
//
// Headless / GUI Ghidra script that exports decompiled C for every function
// in the current AT&T 3B2 program (WE 32100 COFF/ELF/ROM or 80186 CIO pump
// firmware) with deterministic ordering, memory map summary, string table,
// function boundaries, addresses, calling conventions, and comments.
//
// Usage (analyzeHeadless):
//   analyzeHeadless <proj_dir> <proj_name> -process <prog> -noanalysis \
//       -scriptPath <3b2-ghidra>/ghidra_scripts \
//       -postScript Export3B2Decomp.java <output.c> [filter]
//
// Arguments:
//   args[0] : Output file path (if omitted or empty, writes to stdout).
//   args[1] : Optional comma-separated filter of memory block names or
//             function-name prefixes (default: export all functions).
//
//@category AT&T 3B2
//@runtime Java

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.ConsoleTaskMonitor;

public class Export3B2Decomp extends GhidraScript {

	private static final int DECOMPILE_TIMEOUT_SECS = 60;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		File outFile = null;
		PrintWriter out;

		if (args.length >= 1 && !args[0].isEmpty()) {
			outFile = new File(args[0]);
			if (outFile.getParentFile() != null) {
				outFile.getParentFile().mkdirs();
			}
			out = new PrintWriter(
				new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8));
		}
		else {
			out = new PrintWriter(System.out, true) {
				@Override
				public void close() {
					flush();
				}
			};
		}

		List<String> filters = new ArrayList<>();
		if (args.length >= 2 && !args[1].isEmpty() && !"all".equalsIgnoreCase(args[1])) {
			for (String tok : args[1].split(",")) {
				String trimmed = tok.trim();
				if (!trimmed.isEmpty()) {
					filters.add(trimmed);
				}
			}
		}

		DecompInterface decomp = new DecompInterface();
		DecompileOptions opts = new DecompileOptions();
		decomp.setOptions(opts);
		decomp.openProgram(currentProgram);

		int exported = 0;
		int failed = 0;
		try {
			List<Function> fns = new ArrayList<>();
			for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
				if (matchesFilter(fn, filters)) {
					fns.add(fn);
				}
			}
			fns.sort((a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint()));

			writeProgramHeader(out, fns.size(), filters);
			writeMemoryMap(out);
			writeStringTable(out);

			Listing listing = currentProgram.getListing();
			for (Function fn : fns) {
				if (monitor.isCancelled()) {
					break;
				}
				writeFunctionHeader(out, fn);
				writeFunctionComments(out, listing, fn);

				DecompileResults res = decomp.decompileFunction(
					fn, DECOMPILE_TIMEOUT_SECS, new ConsoleTaskMonitor());
				if (res != null && res.decompileCompleted()
						&& res.getDecompiledFunction() != null) {
					out.println(res.getDecompiledFunction().getC());
					exported++;
				}
				else {
					String err = (res != null) ? res.getErrorMessage() : "null result";
					out.println("/* DECOMPILE FAILED: " + err + " */");
					failed++;
				}
				out.println();
			}
		}
		finally {
			decomp.dispose();
			out.flush();
			out.close();
		}

		String summary = String.format(
			"Export3B2Decomp: exported %d functions (%d failed)", exported, failed);
		if (outFile != null) {
			println(summary + " -> " + outFile.getAbsolutePath());
		}
		else {
			println(summary);
		}
	}

	private boolean matchesFilter(Function fn, List<String> filters) {
		if (filters.isEmpty()) {
			return true;
		}
		String fnName = fn.getName();
		MemoryBlock blk = currentProgram.getMemory().getBlock(fn.getEntryPoint());
		String blkName = (blk != null) ? blk.getName() : "";
		for (String f : filters) {
			if (fnName.startsWith(f) || blkName.equalsIgnoreCase(f)) {
				return true;
			}
		}
		return false;
	}

	private void writeProgramHeader(PrintWriter out, int fnCount, List<String> filters) {
		out.println("/* AT&T 3B2 decompile export (Export3B2Decomp.java)");
		out.println(" * program:   " + currentProgram.getName());
		out.println(" * format:    " + currentProgram.getExecutableFormat());
		out.println(" * language:  " + currentProgram.getLanguage().getLanguageID());
		out.println(" * compiler:  " + currentProgram.getCompilerSpec().getCompilerSpecID());
		out.println(" * functions: " + fnCount);
		if (!filters.isEmpty()) {
			out.println(" * filter:    " + String.join(", ", filters));
		}
		out.println(" */");
		out.println();
	}

	private void writeMemoryMap(PrintWriter out) {
		out.println("/* MEMORY_MAP");
		MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
		Arrays.sort(blocks, (a, b) -> a.getStart().compareTo(b.getStart()));
		for (MemoryBlock blk : blocks) {
			String perms = (blk.isRead() ? "r" : "-")
				+ (blk.isWrite() ? "w" : "-")
				+ (blk.isExecute() ? "x" : "-")
				+ (blk.isVolatile() ? "v" : "-");
			out.printf(" *   %-18s %s .. %s  (0x%06X bytes) [%s] %s%n",
				blk.getName(),
				blk.getStart(),
				blk.getEnd(),
				blk.getSize(),
				perms,
				blk.isInitialized() ? "init" : "uninit");
		}
		out.println(" */");
		out.println();
	}

	private void writeStringTable(PrintWriter out) {
		out.println("/* STRING_TABLE");
		TreeMap<Address, StringEntry> strings = new TreeMap<>();
		Listing listing = currentProgram.getListing();
		DataIterator it = listing.getDefinedData(true);

		while (it.hasNext()) {
			Data d = it.next();
			if (!(d.getDataType() instanceof TerminatedStringDataType
					|| d.getDataType() instanceof StringDataType)) {
				continue;
			}
			Object val = d.getValue();
			if (val == null) {
				continue;
			}
			Address addr = d.getAddress();
			MemoryBlock blk = currentProgram.getMemory().getBlock(addr);
			String blkName = (blk != null) ? blk.getName() : "-";
			Symbol prim = currentProgram.getSymbolTable().getPrimarySymbol(addr);
			String name = (prim != null) ? prim.getName() : "-";
			strings.put(addr, new StringEntry(blkName, name, val.toString()));
		}

		if (strings.isEmpty()) {
			out.println(" *   (no defined strings)");
		}
		else {
			for (var e : strings.entrySet()) {
				out.printf(" *   STRING %-12s %-12s %-28s %s%n",
					e.getKey(), e.getValue().block, e.getValue().name,
					cEscape(e.getValue().value));
			}
		}
		out.println(" */");
		out.println();
	}

	private void writeFunctionHeader(PrintWriter out, Function fn) {
		Address entry = fn.getEntryPoint();
		AddressSetView body = fn.getBody();
		Address minAddr = (body != null && !body.isEmpty()) ? body.getMinAddress() : entry;
		Address maxAddr = (body != null && !body.isEmpty()) ? body.getMaxAddress() : entry;
		long byteSize = (body != null) ? body.getNumAddresses() : 0L;
		MemoryBlock blk = currentProgram.getMemory().getBlock(entry);
		String blkName = (blk != null) ? blk.getName() : "-";

		int xrefCount = 0;
		ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(entry);
		while (refs.hasNext()) {
			refs.next();
			xrefCount++;
		}

		out.println("/* ============================================================ */");
		out.println("/* function:   " + fn.getName());
		out.println(" *  entry:      " + entry + "  (block: " + blkName + ")");
		out.printf( " *  bounds:     %s .. %s  (%d bytes)%n", minAddr, maxAddr, byteSize);
		out.println(" *  convention: " + fn.getCallingConventionName());
		out.println(" *  signature:  " + fn.getSignature().getPrototypeString());
		out.println(" *  xrefs_in:   " + xrefCount);

		String plate = fn.getComment();
		if (plate != null && !plate.isBlank()) {
			out.println(" *  comment:");
			for (String line : plate.split("\\r?\\n")) {
				out.println(" *    " + line);
			}
		}
		out.println(" */");
	}

	private void writeFunctionComments(PrintWriter out, Listing listing, Function fn) {
		AddressSetView body = fn.getBody();
		if (body == null || body.isEmpty()) {
			return;
		}
		List<String> notes = new ArrayList<>();
		CodeUnitIterator it = listing.getCodeUnits(body, true);
		while (it.hasNext()) {
			CodeUnit cu = it.next();
			String pre = cu.getComment(CodeUnit.PRE_COMMENT);
			String eol = cu.getComment(CodeUnit.EOL_COMMENT);
			if (pre != null && !pre.isBlank()) {
				notes.add(String.format(" *   %s [PRE] %s",
					cu.getAddress(), pre.replace('\n', ' ').trim()));
			}
			if (eol != null && !eol.isBlank()) {
				notes.add(String.format(" *   %s [EOL] %s",
					cu.getAddress(), eol.replace('\n', ' ').trim()));
			}
		}
		if (!notes.isEmpty()) {
			out.println("/* ANNOTATIONS");
			for (String n : notes) {
				out.println(n);
			}
			out.println(" */");
		}
	}

	private static final class StringEntry {
		final String block;
		final String name;
		final String value;

		StringEntry(String block, String name, String value) {
			this.block = block;
			this.name = name;
			this.value = value;
		}
	}

	private static String cEscape(String s) {
		StringBuilder sb = new StringBuilder();
		sb.append('"');
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '\\': sb.append("\\\\"); break;
				case '"':  sb.append("\\\""); break;
				case '\n': sb.append("\\n"); break;
				case '\r': sb.append("\\r"); break;
				case '\t': sb.append("\\t"); break;
				case '\0': sb.append("\\0"); break;
				default:
					if (c >= 0x20 && c < 0x7F) {
						sb.append(c);
					}
					else {
						sb.append(String.format("\\x%02x", (int) c & 0xFF));
					}
			}
		}
		sb.append('"');
		return sb.toString();
	}
}
