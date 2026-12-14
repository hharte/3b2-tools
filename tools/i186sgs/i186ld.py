#!/usr/bin/env python3
"""AT&T SVR3 SGS 16-bit Intel 80186 COFF Linker (i186ld).

Links B16MAGIC (0x0142) / X86MAGIC (0x0148) relocatable COFF .o files
guided by an AT&T .ifile SECTIONS script into a stripped 3B2 CIO pump
COFF image (/lib/pump/*).
"""

import argparse
import os
import re
import struct
import sys

from coff_i186 import (
    B16MAGIC, X86MAGIC,
    F_RELFLG, F_EXEC, F_LNNO, F_LSYMS, F_AR32W,
    STYP_REG, STYP_TEXT, STYP_DATA, STYP_BSS,
    R_ABS, R_DIR16, R_REL16, R_OFF16, R_SEG12, R_PCRBYTE, R_PCRWORD,
    C_EXT,
    CoffFile, CoffSection,
)


def strip_c_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def parse_ifile(path):
    """Parse an AT&T .ifile SECTIONS block into ordered output section specs."""
    with open(path, "r", encoding="utf-8") as f:
        text = strip_c_comments(f.read())

    m = re.search(r"SECTIONS\s*\{(.*)\}", text, flags=re.S)
    if not m:
        raise ValueError(f"No SECTIONS block in {path}")
    body = m.group(1)

    specs = []
    # Match entries like: .start 0x0500 : { *(.start) }
    # or: .cio_are ALIGN(16) : { . += 32; }
    for entry in re.finditer(r"(\.[A-Za-z0-9_]+)\s*([^:]*):\s*\{([^}]*)\}", body):
        sname = entry.group(1).strip()
        attrs = entry.group(2).strip()
        cmds = entry.group(3).strip()

        addr = None
        align = 2
        if attrs:
            ma = re.search(r"ALIGN\s*\(\s*([^)]+)\s*\)", attrs)
            if ma:
                align = int(ma.group(1), 0)
            else:
                addr = int(attrs, 0)

        input_secs = re.findall(r"\*\(\s*(\.[A-Za-z0-9_]+)\s*\)", cmds)
        pad_size = 0
        mp = re.search(r"\.\s*\+=\s*([^;]+);", cmds)
        if mp:
            pad_size = int(mp.group(1).strip(), 0)

        specs.append({
            "name": sname,
            "addr": addr,
            "align": align,
            "inputs": input_secs,
            "pad_size": pad_size,
        })
    return specs


def section_flags_for(name):
    if name in (".start", ".text"):
        return STYP_TEXT
    if name == ".data":
        return STYP_DATA
    if name == ".bss":
        return STYP_BSS
    return STYP_REG


def link_files(ifile_path, obj_paths, out_path, strip=True, magic=B16MAGIC, lsyms_flag=False):
    specs = parse_ifile(ifile_path)
    objs = []
    for p in obj_paths:
        with open(p, "rb") as f:
            objs.append((p, CoffFile.from_bytes(f.read())))

    # Collect output sections
    out_secs = {}
    out_order = []
    # Map (obj_idx, in_sec_num_1based) -> (out_sec_name, base_offset_in_out_sec)
    in_sec_map = {}

    for sp in specs:
        sname = sp["name"]
        flags = section_flags_for(sname)
        osec = CoffSection(name=sname, flags=flags)
        out_secs[sname] = osec
        out_order.append((sp, osec))

        for in_name in sp["inputs"]:
            for oidx, (opath, cf) in enumerate(objs):
                for sidx, isec in enumerate(cf.sections):
                    if isec.name == in_name:
                        # Align each input contribution to 2 bytes
                        if osec.size & 1:
                            if flags & STYP_BSS:
                                osec._explicit_size = (osec._explicit_size or 0) + 1
                            else:
                                osec.data.append(0x90 if (flags & STYP_TEXT) else 0x00)
                        base_off = osec.size
                        in_sec_map[(oidx, sidx + 1)] = (sname, base_off)
                        if flags & STYP_BSS:
                            osec._explicit_size = (osec._explicit_size or 0) + isec.size
                        else:
                            osec.data.extend(isec.data)

        if sp["pad_size"] > 0:
            if (flags & STYP_BSS) or (flags == STYP_REG and not sp["inputs"]):
                osec._explicit_size = (osec._explicit_size or 0) + sp["pad_size"]
            else:
                osec.data.extend(b"\x00" * sp["pad_size"])

    # Assign physical/virtual addresses
    dot = 0
    for sp, osec in out_order:
        if sp["addr"] is not None:
            dot = sp["addr"]
        else:
            align = sp["align"]
            if align > 1:
                dot = (dot + align - 1) & ~(align - 1)
        osec.paddr = dot
        osec.vaddr = dot
        dot += osec.size

    # Build global & per-object symbol resolution tables
    global_syms = {}
    obj_sym_vals = []
    for oidx, (opath, cf) in enumerate(objs):
        local_map = {}
        for sym_idx, sym in enumerate(cf.symbols):
            if sym.scnum > 0:
                mapped = in_sec_map.get((oidx, sym.scnum))
                if mapped is None:
                    continue
                osname, base_off = mapped
                abs_addr = out_secs[osname].vaddr + base_off + sym.value
                local_map[sym_idx] = abs_addr
                if sym.sclass == C_EXT and sym.name:
                    global_syms[sym.name] = abs_addr
            elif sym.scnum == -1:
                local_map[sym_idx] = sym.value
                if sym.sclass == C_EXT and sym.name:
                    global_syms[sym.name] = sym.value
        obj_sym_vals.append(local_map)

    # Apply all relocations
    undefs = set()
    for oidx, (opath, cf) in enumerate(objs):
        for sidx, isec in enumerate(cf.sections):
            if not isec.relocs:
                continue
            mapped = in_sec_map.get((oidx, sidx + 1))
            if mapped is None:
                continue
            osname, base_off = mapped
            osec = out_secs[osname]
            if osec.flags & STYP_BSS:
                continue

            for (rvaddr, rsym_idx, rtype) in isec.relocs:
                if rtype == R_ABS:
                    continue
                sym = cf.symbols[rsym_idx]
                if rsym_idx in obj_sym_vals[oidx]:
                    target = obj_sym_vals[oidx][rsym_idx]
                elif sym.name in global_syms:
                    target = global_syms[sym.name]
                else:
                    undefs.add(sym.name)
                    continue

                patch_off = base_off + rvaddr
                patch_vaddr = osec.vaddr + patch_off

                if rtype in (R_DIR16, R_OFF16):
                    addend = struct.unpack_from("<H", osec.data, patch_off)[0]
                    val = (target + addend) & 0xFFFF
                    struct.pack_into("<H", osec.data, patch_off, val)
                elif rtype in (R_REL16, R_PCRWORD):
                    # Assembler stored (expr.addend - (off + 2)) in the word
                    # Adjust by (target - (osec.vaddr + base_off))
                    addend = struct.unpack_from("<h", osec.data, patch_off)[0]
                    # rel = target + orig_addend - (patch_vaddr + 2)
                    # Since addend = orig_addend - (rvaddr + 2),
                    # target + addend - (osec.vaddr + base_off) == target + orig_addend - (patch_vaddr + 2)
                    rel = (target + addend - (osec.vaddr + base_off)) & 0xFFFF
                    struct.pack_into("<H", osec.data, patch_off, rel)
                elif rtype == R_PCRBYTE:
                    addend = struct.unpack_from("<b", osec.data, patch_off)[0]
                    rel = (target + addend - (osec.vaddr + base_off)) & 0xFF
                    struct.pack_into("<B", osec.data, patch_off, rel)
                elif rtype == R_SEG12:
                    seg = (target >> 4) & 0xFFFF
                    struct.pack_into("<H", osec.data, patch_off, seg)
                else:
                    raise ValueError(f"Unsupported relocation type 0o{rtype:o} in {opath}")

    if undefs:
        raise RuntimeError(f"Undefined symbols: {', '.join(sorted(undefs))}")

    flags = F_AR32W | F_EXEC | F_RELFLG | F_LNNO
    if lsyms_flag:
        flags |= F_LSYMS

    out_cf = CoffFile(magic=magic, flags=flags, timdat=0)
    for _, osec in out_order:
        out_cf.sections.append(osec)

    with open(out_path, "wb") as f:
        f.write(out_cf.to_bytes())
    return out_cf


def main():
    ap = argparse.ArgumentParser(description="AT&T SVR3 SGS 80186 COFF Linker (i186ld)")
    ap.add_argument("-s", "--strip", action="store_true", default=True, help="Strip symbols")
    ap.add_argument("-o", "--output", required=True, help="Output COFF executable")
    ap.add_argument("--x86", action="store_true", help="Emit X86MAGIC (0x0148)")
    ap.add_argument("--lsyms", action="store_true", help="Set F_LSYMS (0x020f like scsi1)")
    ap.add_argument("inputs", nargs="+", help="Input .ifile and .o files")
    args = ap.parse_args()

    ifiles = [p for p in args.inputs if p.endswith(".ifile")]
    objs = [p for p in args.inputs if not p.endswith(".ifile")]
    if len(ifiles) != 1:
        sys.exit("i186ld: exactly one .ifile linker script is required")
    magic = X86MAGIC if args.x86 else B16MAGIC
    link_files(ifiles[0], objs, args.output, strip=args.strip, magic=magic, lsyms_flag=args.lsyms)


if __name__ == "__main__":
    main()
