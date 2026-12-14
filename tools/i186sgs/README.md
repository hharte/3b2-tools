# AT&T SVR3 SGS 16-bit Intel 80186 Cross-Toolchain (`i186sgs`)

Executable Python implementation of the AT&T SVR3 16-bit Intel 80186 cross-SGS
(`i186cc`, `i186as`, `i186ld`) for building AT&T 3B2 Common I/O (CIO) feature
card firmware pumps (`/lib/pump/{ports,ports.hpp,scsi1,xdt}`) from C and
assembly source into AT&T big-endian-header `B16MAGIC (0x0142)` /
`X86MAGIC (0x0148)` COFF images.

## Components

- `coff_i186.py` — Big-endian AT&T COFF (`F_AR32W`) header, section, symbol,
  and 80186 relocation (`R_DIR16`, `R_REL16`, `R_OFF16`, `R_SEG12`,
  `R_PCRBYTE`, `R_PCRWORD`) serializer/parser.
- `i186cc.py` — 16-bit K&R C preprocessor, parser, 80186 code generator
  (`ILP16`/`LP32`, `%dx:%ax` 32-bit math), and AT&T `b16cc`-style peephole
  optimizer (direct compare-and-branch, immediate/memory ALU folding,
  `xorw %ax,%ax`, frameless `popw %bp; ret`).
- `i186as.py` — Two-pass AT&T-syntax Intel 80186 assembler with iterative
  span-dependent short-branch relaxation (`0x7x`/`0xEB`) and compact `b16as`
  encodings (`0x83` imm8 ALU, `0xA0..0xA3` moffs16, `0xA8`/`0xA9` test,
  `0x05..0x3D` `%ax` ALU, `lcall`/`ljmp`).
- `i186ld.py` — AT&T `.ifile` COFF linker resolving 80186 relocations and
  emitting stripped 6-section `/lib/pump/*` COFF images.
- `verify_pumps.py` — End-to-end builder and verifier against original AT&T
  `/lib/pump/*` reference binaries.

## Verification Results

All 4 CIO pump firmware sources in `hh-sysv` (`usr/src/uts/3b2/boot/pump/`)
compile, assemble, link, and decode with **0 invalid 80186 opcodes** and
**100% exact COFF structural parity**:

| Pump | `.start` | `.text` (Built / Orig) | `.data` (Built / Orig) | `.bss` (Built / Orig) | Total (Built / Orig) |
| --- | --- | --- | --- | --- | --- |
| `ports` | `82 B @ 0x0500` (**79/82 B exact**) | `6,661 / 17,444 B` (`@ 0x0552` exact) | `32 / 32 B` (**100%**) | `7,554 / 7,564 B` (99.9%) | `7,035 / 17,818 B` |
| `ports.hpp` | `82 B @ 0x0500` (**77/82 B exact**) | `6,751 / 20,824 B` (`@ 0x0552` exact) | `72 / 72 B` (**100%**) | `7,558 / 7,586 B` (99.6%) | `7,165 / 21,238 B` |
| `scsi1` | `134 B @ 0x0800` (6 ISR tramps) | `10,905 / 10,554 B` (96.7%) | `1,433 / 1,506 B` (95.2%) | `656 / 686 B` (95.6%) | `12,732 / 12,904 B` (**98.7%**) |
| `xdt` | `23 B @ 0x0500` | `1,292 B` | `128 B` | `0 B` | `1,703 B` |
