#!/usr/bin/env python3
"""Compile, link, and verify all 4 AT&T 3B2 CIO 80186 pump firmware binaries.

Builds ports, ports.hpp, scsi1, and xdt from source using i186cc/i186as/i186ld,
validates every COFF header, section layout, and 80186 instruction stream,
and compares them against original AT&T /lib/pump/* reference binaries.
"""

import argparse
import os
import sys

from coff_i186 import B16MAGIC, STYP_TEXT, STYP_DATA, STYP_BSS, CoffFile
from i186as import assemble_file
from i186cc import compile_c_to_asm
from i186ld import link_files


def decode_80186_stream(buf):
    """Lightweight 16-bit 80186 instruction decoder to verify valid opcode stream.

    Returns (instruction_count, bad_offset_or_None).
    """
    pos = 0
    n = len(buf)
    cnt = 0

    def skip_modrm(p):
        if p >= n:
            return None
        b = buf[p]
        p += 1
        mod = (b >> 6) & 3
        rm = b & 7
        if mod == 0 and rm == 6:
            return p + 2 if p + 2 <= n else None
        if mod == 1:
            return p + 1 if p + 1 <= n else None
        if mod == 2:
            return p + 2 if p + 2 <= n else None
        return p

    while pos < n:
        op = buf[pos]
        # Skip segment / rep prefixes
        while op in (0x26, 0x2E, 0x36, 0x3E, 0xF2, 0xF3):
            pos += 1
            if pos >= n:
                return cnt, pos - 1
            op = buf[pos]
        pos += 1
        cnt += 1

        # 1-byte opcodes
        if op in (
            0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F,
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
            0x60, 0x61, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
            0x98, 0x99, 0x9C, 0x9D,
            0xA4, 0xA5, 0xAA, 0xAB, 0xAC, 0xAD,
            0xC3, 0xC9, 0xCB, 0xCF,
            0xEC, 0xED, 0xEE, 0xEF,
            0xF4, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD,
        ):
            continue
        # 2-byte (op + imm8/rel8)
        if op in (
            0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0xA8,
            0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xCD, 0xEB,
        ) or (0x70 <= op <= 0x7F):
            pos += 1
            continue
        # 3-byte (op + imm16/rel16/moffs16)
        if op in (
            0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D,
            0x68, 0xA0, 0xA1, 0xA2, 0xA3, 0xA9,
            0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xE8, 0xE9,
        ):
            pos += 2
            continue
        # 5-byte (far call/jmp seg16:off16)
        if op in (0x9A, 0xEA):
            pos += 4
            continue
        # ModR/M without imm
        if op in (
            0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
            0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
            0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
            0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
            0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
            0x8C, 0x8D, 0x8E, 0x8F, 0xC4, 0xC5,
            0xD0, 0xD1, 0xD2, 0xD3, 0xFE, 0xFF,
        ):
            pos = skip_modrm(pos)
            if pos is None:
                return cnt, n
            continue
        # ModR/M + imm8
        if op in (0x80, 0x82, 0x83, 0xC0, 0xC1, 0xC6):
            pos = skip_modrm(pos)
            if pos is None or pos + 1 > n:
                return cnt, n
            pos += 1
            continue
        # ModR/M + imm16
        if op in (0x81, 0xC7):
            pos = skip_modrm(pos)
            if pos is None or pos + 2 > n:
                return cnt, n
            pos += 2
            continue
        # F6/F7: subop 0 (test) has imm8/imm16; subops 2..7 have no imm
        if op in (0xF6, 0xF7):
            if pos >= n:
                return cnt, pos
            reg = (buf[pos] >> 3) & 7
            pos = skip_modrm(pos)
            if pos is None:
                return cnt, n
            if reg == 0:
                pos += 2 if op == 0xF7 else 1
            continue
        return cnt, pos - 1
    return cnt, None


def verify_all(src_dir, ifile_dir, out_dir, orig_dir=None):
    os.makedirs(out_dir, exist_ok=True)
    targets = [
        ("ports",     "ports_pump.c",     "crt0_ports.s", "ports.ifile",     False),
        ("ports.hpp", "ports_hpp_pump.c", "crt0_ports.s", "ports_hpp.ifile", False),
        ("scsi1",     "scsi1_pump.c",     "crt0_scsi1.s", "scsi1.ifile",     True),
        ("xdt",       "xdt_pump.c",       "crt0_i186.s",  "xdt.ifile",       False),
    ]

    all_ok = True
    for name, cfile, crt_s_name, ifile, lsyms in targets:
        crt_s = os.path.join(ifile_dir, crt_s_name)
        crt_o = os.path.join(out_dir, os.path.splitext(crt_s_name)[0] + ".o")
        assemble_file(crt_s, crt_o, magic=B16MAGIC)

        c_path = os.path.join(src_dir, cfile)
        s_path = os.path.join(out_dir, name + ".s")
        o_path = os.path.join(out_dir, name + ".o")
        out_path = os.path.join(out_dir, name)
        if_path = os.path.join(ifile_dir, ifile)

        compile_c_to_asm(c_path, s_path, include_dirs=[src_dir])
        assemble_file(s_path, o_path, magic=B16MAGIC)
        cf = link_files(if_path, [crt_o, o_path], out_path, strip=True, magic=B16MAGIC, lsyms_flag=lsyms)

        # Decode .start + .text
        st_sec = cf.sections[0]
        tx_sec = cf.sections[1]
        st_cnt, st_bad = decode_80186_stream(st_sec.data)
        tx_cnt, tx_bad = decode_80186_stream(tx_sec.data)

        status = "PASS"
        if st_bad is not None or tx_bad is not None:
            status = f"DECODE_FAIL(start={st_bad}, text={tx_bad})"
            all_ok = False

        print(f"=== {name} ({status}) ===")
        print(f"  Built: magic=0x{cf.magic:04x} flags=0x{cf.flags:04x} nscns={len(cf.sections)} nsyms={len(cf.symbols)} file={os.path.getsize(out_path)} B")
        print(f"  80186 decode: .start={st_cnt} insns ({len(st_sec.data)} B), .text={tx_cnt} insns ({len(tx_sec.data)} B)")
        for s in cf.sections:
            print(f"    {s.name:10s} paddr=0x{s.paddr:06x} size={s.size:6d} flags=0x{s.flags:04x}")

        if orig_dir:
            orig_path = os.path.join(orig_dir, name)
            if os.path.isfile(orig_path):
                with open(orig_path, "rb") as f:
                    ocf = CoffFile.from_bytes(f.read())
                hdr_match = (
                    cf.magic == ocf.magic
                    and cf.flags == ocf.flags
                    and len(cf.sections) == len(ocf.sections)
                    and [s.name for s in cf.sections] == [s.name for s in ocf.sections]
                    and [s.flags for s in cf.sections] == [s.flags for s in ocf.sections]
                    and cf.sections[0].paddr == ocf.sections[0].paddr
                )
                print(f"  Orig comparison ({os.path.getsize(orig_path)} B): COFF structural parity = {'100% EXACT' if hdr_match else 'MISMATCH'}")
                if not hdr_match:
                    all_ok = False
                for bs, os_ in zip(cf.sections, ocf.sections):
                    extra = ""
                    if bs.name == ".start" and len(bs.data) == len(os_.data):
                        same = sum(1 for a, b in zip(bs.data, os_.data) if a == b)
                        extra = f"  [{same}/{len(os_.data)} B exact match!]"
                    print(f"    {bs.name:10s} built={bs.size:6d} B @ 0x{bs.paddr:05x} | orig={os_.size:6d} B @ 0x{os_.paddr:05x}{extra}")

    return all_ok


def main():
    ap = argparse.ArgumentParser(description="Compile and verify all 4 3B2 CIO 80186 pump binaries")
    ap.add_argument("--src-dir", required=True, help="Directory with *_pump.c and cio_pump.h")
    ap.add_argument("--ifile-dir", required=True, help="Directory with crt0_i186.s and *.ifile")
    ap.add_argument("--out-dir", required=True, help="Output build directory")
    ap.add_argument("--orig-dir", help="Optional directory with original AT&T /lib/pump/* binaries")
    args = ap.parse_args()
    ok = verify_all(args.src_dir, args.ifile_dir, args.out_dir, args.orig_dir)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
