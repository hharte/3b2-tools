# 3b2-ghidra

<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright 2026 Howard M. Harte -->

Ghidra extension for reverse engineering AT&T 3B2 systems based on the Western
Electric WE 32100 and WE 32200 processors (3B2/300, /310, /400, /500, /600,
/700, and /1000).

## Features

- **SLEIGH processor module** (`data/languages/`):
  - `WE32100:BE:32:default` (`we32100.slaspec` / `we32100.sinc`)
  - `WE32200:BE:32:default` (`we32200.slaspec` / `we32100.sinc`)
  - Big-endian 32-bit data space with little-endian instruction-stream
    immediates and displacements, upward-growing stack, expanded-type operand
    prefixes, WE 32106 / WE 32206 MAU (`SPOP*`) coprocessor instructions, and
    AT&T SVR3/SVR4 C calling convention (`we32100.cspec`).
- **COFF / `mkboot` Loader** (`We32CoffLoader.java`):
  - Loads WE 32100 COFF executables, relocatable objects, and `mkboot` driver
    objects (`M32MAGIC` `0x0170` and `M32TVMAGIC` `0x0171`), including `.text`,
    `.data`, `.bss`, `.init`, `.lib`, entry points, and COFF symbol tables.
- **Boot ROM Loader** (`We32RomLoader.java`):
  - Loads 3B2/400 (Rev 2, 32 KB / 64 KB) and 3B2/700 (Rev 3, 128 KB) boot ROMs
    at `0x00000000`, creates volatile SBD/MMU/CSR/CSER/DUART/DMAC/NVRAM/TOD
    MMIO blocks and main RAM at `0x02000000`, and seeds the reset entry point
    from the reset PCB pointer at `0x00000080`.

## Building

Set `GHIDRA_INSTALL_DIR` to a Ghidra 12.x installation and run Gradle:

```sh
gradle -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" buildExtension
```

The extension archive is written to `dist/`. To compile only the SLEIGH
specifications:

```sh
gradle -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" compileSleigh
```
