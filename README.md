# 3b2-tools

Reverse-engineering, disassembly, and binary analysis tools for AT&T 3B2
systems (WE 32100 / WE 32200 CPUs, 80186 CIO feature cards, and UNIX System V
Release 3 / Release 4 binaries).

Licensed under MIT OR Apache-2.0.

## Contents

- [ghidra/3b2-ghidra/](ghidra/3b2-ghidra/README.md): Ghidra 12 extension
  providing:
  - WE 32100 and WE 32200 SLEIGH processor specifications (`we32100.ldefs`,
    `we32100.pspec`, `we32100.cspec`, `we32100.slaspec`, `we32200.slaspec`,
    `we32100.sinc`).
  - `We32CoffLoader`: AT&T SGS WE 32100 COFF loader (`FBOMAGIC`/`M32MAGIC`).
  - `We32RomLoader`: AT&T 3B2 system ROM loader.
  - `CioPumpLoader` and `CioPumpAnalyzer`: 80186 CIO card firmware pump
    loader (`B16MAGIC`/`X86MAGIC` big-endian COFF with little-endian 80186
    payloads and `.start` entry point) and MMIO/PCB/vector analyzer.
  - `data/cio_mmio.h`: 80186 PCB and CIO peripheral register definitions.
  - `ghidra_scripts/Export3B2Decomp.java`: headless batch decompilation
    exporter.
  - `tools/build_3b2_headers.py`: extracts Ghidra-parseable 3B2 SVR3.2 and
    SVR4.0 system headers from sibling `../hh-sysv`.
- `tools/`: host-side 3B2 reverse-engineering and build-automation helpers
  (`3b2_bridge.py` for persistent SIMH `3b2-700` console RPC, `verify_tu.py`
  for matching-decompilation verification against native AT&T `dis`).

## Building the Ghidra Extension

```sh
cd ghidra/3b2-ghidra
gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra buildExtension
```

The extension zip is written to `ghidra/3b2-ghidra/dist/`.
