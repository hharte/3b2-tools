#!/usr/bin/env python3
"""AT&T SVR3 SGS 16-bit Intel 80186 Assembler (i186as).

Assembles AT&T-syntax 80186 assembly (.s) into AT&T big-endian-header
B16MAGIC (0x0142) or X86MAGIC (0x0148) relocatable COFF object files (.o).

Supports AT&T b16as compact encodings and iterative span-dependent branch
relaxation (2-byte short jcc/jmp when within [-128, 127], 0x83 sign-extended
imm8 ALU, 0xA0..0xA3 accumulator direct-mem mov, 0xA8/0xA9 test %al/%ax,
0x05..0x3D ALU %ax imm16, xchg, lcall/ljmp).
"""

import argparse
import os
import re
import struct
import sys

from coff_i186 import (
    B16MAGIC, X86MAGIC, F_AR32W,
    STYP_TEXT, STYP_DATA, STYP_BSS,
    R_DIR16, R_PCRWORD, R_PCRBYTE,
    C_EXT, C_STAT,
    CoffFile, CoffSection, CoffSymbol,
)

REG16 = {"%ax": 0, "%cx": 1, "%dx": 2, "%bx": 3, "%sp": 4, "%bp": 5, "%si": 6, "%di": 7}
REG8  = {"%al": 0, "%cl": 1, "%dl": 2, "%bl": 3, "%ah": 4, "%ch": 5, "%dh": 6, "%bh": 7}
SREG  = {"%es": 0, "%cs": 1, "%ss": 2, "%ds": 3}
SEG_PREFIX = {"%es": 0x26, "%cs": 0x2E, "%ss": 0x36, "%ds": 0x3E}

NOOP_OPS = {
    "nop": 0x90, "hlt": 0xF4, "cli": 0xFA, "sti": 0xFB,
    "cld": 0xFC, "std": 0xFD, "clc": 0xF8, "stc": 0xF9,
    "cbw": 0x98, "cwd": 0x99, "ret": 0xC3, "lret": 0xCB,
    "iret": 0xCF, "pushf": 0x9C, "popf": 0x9D,
    "pusha": 0x60, "popa": 0x61, "leave": 0xC9,
    "rep": 0xF3, "movsb": 0xA4, "movsw": 0xA5,
    "stosb": 0xAA, "stosw": 0xAB, "lodsb": 0xAC, "lodsw": 0xAD,
}

ALU_OPS = {
    "add": 0, "or": 1, "adc": 2, "sbb": 3,
    "and": 4, "sub": 5, "xor": 6, "cmp": 7,
}

SHIFT_OPS = {
    "rol": 0, "ror": 1, "rcl": 2, "rcr": 3,
    "shl": 4, "sal": 4, "shr": 5, "sar": 7,
}

UNARY_FE = {"inc": 0, "dec": 1}
UNARY_F6 = {"not": 2, "neg": 3, "mul": 4, "imul": 5, "div": 6, "idiv": 7}

JCC_OPS = {
    "jo": 0x70, "jno": 0x71, "jb": 0x72, "jnae": 0x72, "jc": 0x72,
    "jae": 0x73, "jnb": 0x73, "jnc": 0x73,
    "je": 0x74, "jz": 0x74, "jne": 0x75, "jnz": 0x75,
    "jbe": 0x76, "jna": 0x76, "ja": 0x77, "jnbe": 0x77,
    "js": 0x78, "jns": 0x79,
    "jl": 0x7C, "jnge": 0x7C, "jge": 0x7D, "jnl": 0x7D,
    "jle": 0x7E, "jng": 0x7E, "jg": 0x7F, "jnle": 0x7F,
}

RM16_MAP = {
    ("%bx", "%si"): 0, ("%si", "%bx"): 0,
    ("%bx", "%di"): 1, ("%di", "%bx"): 1,
    ("%bp", "%si"): 2, ("%si", "%bp"): 2,
    ("%bp", "%di"): 3, ("%di", "%bp"): 3,
    ("%si",): 4,
    ("%di",): 5,
    ("%bp",): 6,
    ("%bx",): 7,
}


def modrm(mod, reg, rm):
    return ((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)


def parse_int(s):
    s = s.strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    if s.startswith("-0x") or s.startswith("-0X"):
        return -int(s[1:], 16)
    if s.startswith("0") and len(s) > 1 and not s.startswith("0b"):
        return int(s, 8)
    return int(s, 0)


def split_operands(s):
    ops = []
    cur = []
    depth = 0
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
                cur.append(ch)
            elif ch == "(":
                depth += 1
                cur.append(ch)
            elif ch == ")":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                ops.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        ops.append(tail)
    return ops


def unescape_c_string(s):
    assert s.startswith('"') and s.endswith('"')
    inner = s[1:-1]
    out = bytearray()
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            i += 1
            c = inner[i]
            if c == "n": out.append(0x0A)
            elif c == "r": out.append(0x0D)
            elif c == "t": out.append(0x09)
            elif c == "0": out.append(0x00)
            elif c == "\\": out.append(0x5C)
            elif c == '"': out.append(0x22)
            elif c == "x":
                out.append(int(inner[i+1:i+3], 16))
                i += 2
            else:
                out.append(ord(c))
            i += 1
        else:
            out.append(ord(inner[i]))
            i += 1
    return bytes(out)


class Expr:
    def __init__(self, sym=None, addend=0):
        self.sym = sym
        self.addend = addend


def parse_expr(s):
    s = s.strip()
    if not s:
        return Expr(None, 0)
    try:
        return Expr(None, parse_int(s))
    except ValueError:
        pass
    m = re.match(r"^([A-Za-z_.$][A-Za-z0-9_.$]*)\s*([+-])\s*(.+)$", s)
    if m:
        sym, sign, rhs = m.group(1), m.group(2), m.group(3)
        val = parse_int(rhs)
        return Expr(sym, val if sign == "+" else -val)
    if re.match(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$", s):
        return Expr(s, 0)
    raise ValueError(f"Cannot parse expression: {s!r}")


class Operand:
    def __init__(self, kind, val=None, seg=None, base_regs=None, disp=None):
        self.kind = kind
        self.val = val
        self.seg = seg
        self.base_regs = base_regs
        self.disp = disp


def parse_operand(s):
    s = s.strip()
    if s.startswith("*"):
        sub = parse_operand(s[1:].strip())
        sub.kind = "indir_" + sub.kind
        return sub
    if s in REG16:
        return Operand("reg16", REG16[s])
    if s in REG8:
        return Operand("reg8", REG8[s])
    if s in SREG:
        return Operand("sreg", SREG[s])
    if s.startswith("$"):
        return Operand("imm", parse_expr(s[1:]))

    seg = None
    for sname, spfx in SEG_PREFIX.items():
        if s.startswith(sname + ":"):
            seg = spfx
            s = s[len(sname) + 1:].strip()
            break

    if "(" in s and s.endswith(")"):
        idx = s.index("(")
        disp_str = s[:idx].strip()
        regs_str = s[idx+1:-1].strip()
        regs = tuple(r.strip() for r in regs_str.split(",") if r.strip())
        disp = parse_expr(disp_str) if disp_str else Expr(None, 0)
        return Operand("mem", seg=seg, base_regs=regs, disp=disp)

    return Operand("mem", seg=seg, base_regs=None, disp=parse_expr(s))


class Assembler:
    def __init__(self, magic=B16MAGIC):
        self.magic = magic
        self.sections = {}
        self.sec_order = []
        self.cur_sec = None
        self.labels = {}
        self.globals = set()
        self.sym_indices = {}
        self.symbols = []
        self.short_branches = set()  # line indices using 2-byte short branch
        self._init_sections()

    def _init_sections(self):
        self.sections = {}
        self.sec_order = []
        self._ensure_section(".text", STYP_TEXT)
        self._ensure_section(".data", STYP_DATA)
        self._ensure_section(".bss", STYP_BSS)
        self.cur_sec = ".text"

    def _ensure_section(self, name, flags=None):
        if name not in self.sections:
            if flags is None:
                if name in (".text", ".start"):
                    flags = STYP_TEXT
                elif name == ".data":
                    flags = STYP_DATA
                else:
                    flags = STYP_BSS
            self.sections[name] = CoffSection(name=name, flags=flags)
            self.sec_order.append(name)
        return self.sections[name]

    def _get_sym_idx(self, name):
        if name not in self.sym_indices:
            idx = len(self.symbols)
            self.sym_indices[name] = idx
            self.symbols.append(CoffSymbol(name, 0, 0, 0, C_EXT))
        return self.sym_indices[name]

    def _sec(self):
        return self.sections[self.cur_sec]

    def _emit_bytes(self, bs):
        s = self._sec()
        if s.flags & STYP_BSS:
            s._explicit_size = (s._explicit_size or 0) + len(bs)
        else:
            s.data.extend(bs)

    def _cur_off(self):
        return self._sec().size

    def _emit_u16_expr(self, expr, emit_relocs, reloc_type=R_DIR16):
        s = self._sec()
        off = self._cur_off()
        val = expr.addend
        if emit_relocs and expr.sym is not None:
            if expr.sym in self.labels and reloc_type == R_PCRWORD:
                lsec, loff = self.labels[expr.sym]
                if lsec == self.cur_sec:
                    val = (loff + expr.addend) - (off + 2)
                    self._emit_bytes(struct.pack("<H", val & 0xFFFF))
                    return
            sym_idx = self._get_sym_idx(expr.sym)
            s.relocs.append((off, sym_idx, reloc_type))
            if reloc_type == R_PCRWORD:
                val = (expr.addend - (off + 2)) & 0xFFFF
        self._emit_bytes(struct.pack("<H", val & 0xFFFF))

    def _emit_modrm_mem(self, reg_field, mem_op, emit_relocs):
        if mem_op.base_regs is None:
            self._emit_bytes(bytes([modrm(0, reg_field, 6)]))
            self._emit_u16_expr(mem_op.disp, emit_relocs, R_DIR16)
            return
        rm = RM16_MAP.get(mem_op.base_regs)
        if rm is None:
            raise ValueError(f"Invalid 80186 addressing mode: {mem_op.base_regs}")
        d = mem_op.disp
        if d.sym is None and d.addend == 0 and rm != 6:
            self._emit_bytes(bytes([modrm(0, reg_field, rm)]))
        elif d.sym is None and -128 <= d.addend <= 127:
            self._emit_bytes(bytes([modrm(1, reg_field, rm), d.addend & 0xFF]))
        else:
            self._emit_bytes(bytes([modrm(2, reg_field, rm)]))
            self._emit_u16_expr(d, emit_relocs, R_DIR16)

    def _strip_line(self, line):
        in_str = False
        esc = False
        cut = len(line)
        for i, ch in enumerate(line):
            if in_str:
                if esc: esc = False
                elif ch == "\\": esc = True
                elif ch == '"': in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch in ("/", "#", ";"):
                    cut = i
                    break
        return line[:cut].strip()

    def _assemble_line(self, line_idx, line, record_labels, emit_relocs):
        line = self._strip_line(line)
        if not line:
            return

        while ":" in line:
            idx = line.index(":")
            before = line[:idx].strip()
            if before.startswith("%") or '"' in before or " " in before or "\t" in before:
                break
            if record_labels:
                self.labels[before] = (self.cur_sec, self._cur_off())
            line = line[idx + 1:].strip()
        if not line:
            return

        parts = line.split(None, 1)
        mnem = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if mnem.startswith("."):
            self._handle_directive(mnem, rest, record_labels, emit_relocs)
            return

        self._handle_inst(line_idx, mnem, rest, emit_relocs)

    def _handle_directive(self, mnem, rest, record_labels, emit_relocs):
        if mnem == ".text":
            self.cur_sec = ".text"
        elif mnem == ".data":
            self.cur_sec = ".data"
        elif mnem == ".bss":
            self.cur_sec = ".bss"
        elif mnem == ".section":
            ops = split_operands(rest)
            sname = ops[0].strip('"')
            flags = STYP_TEXT
            if len(ops) > 1:
                fstr = ops[1].strip('"')
                if "x" in fstr: flags = STYP_TEXT
                elif "b" in fstr: flags = STYP_BSS
                else: flags = STYP_DATA
            elif sname == ".bss":
                flags = STYP_BSS
            elif sname == ".data":
                flags = STYP_DATA
            self._ensure_section(sname, flags)
            self.cur_sec = sname
        elif mnem in (".globl", ".global"):
            for sym in split_operands(rest):
                self.globals.add(sym.strip())
        elif mnem == ".align":
            align = parse_int(rest)
            cur = self._cur_off()
            pad = (-cur) % align
            if pad:
                fill = 0x90 if (self._sec().flags & STYP_TEXT) else 0x00
                self._emit_bytes(bytes([fill]) * pad)
        elif mnem == ".byte":
            for op in split_operands(rest):
                self._emit_bytes(bytes([parse_int(op) & 0xFF]))
        elif mnem in (".word", ".short", ".value"):
            for op in split_operands(rest):
                self._emit_u16_expr(parse_expr(op), emit_relocs, R_DIR16)
        elif mnem == ".long":
            for op in split_operands(rest):
                v = parse_int(op)
                self._emit_bytes(struct.pack("<I", v & 0xFFFFFFFF))
        elif mnem in (".space", ".zero", ".skip"):
            ops = split_operands(rest)
            cnt = parse_int(ops[0])
            fill = parse_int(ops[1]) & 0xFF if len(ops) > 1 else 0
            self._emit_bytes(bytes([fill]) * cnt)
        elif mnem in (".string", ".asciz"):
            self._emit_bytes(unescape_c_string(rest) + b"\x00")
        elif mnem == ".ascii":
            self._emit_bytes(unescape_c_string(rest))
        elif mnem == ".comm":
            ops = split_operands(rest)
            sym = ops[0].strip()
            sz = parse_int(ops[1])
            saved = self.cur_sec
            self.cur_sec = ".bss"
            if sz >= 2 and (self._cur_off() & 1):
                self._emit_bytes(b"\x00")
            if record_labels:
                self.labels[sym] = (".bss", self._cur_off())
            self.globals.add(sym)
            self._emit_bytes(b"\x00" * sz)
            self.cur_sec = saved
        elif mnem in (".ident", ".file", ".size", ".type"):
            pass
        else:
            raise ValueError(f"Unknown directive: {mnem} {rest}")

    def _handle_inst(self, line_idx, mnem, rest, emit_relocs):
        if mnem in NOOP_OPS:
            self._emit_bytes(bytes([NOOP_OPS[mnem]]))
            return

        ops = [parse_operand(x) for x in split_operands(rest)] if rest else []

        for op in ops:
            if op.seg is not None:
                self._emit_bytes(bytes([op.seg]))
                break

        # MOV (with compact 0xA0..0xA3 accumulator direct-mem encoding)
        if mnem in ("movb", "movw"):
            w = 1 if mnem == "movw" else 0
            src, dst = ops
            if src.kind == "imm":
                if dst.kind == ("reg16" if w else "reg8"):
                    self._emit_bytes(bytes([(0xB8 if w else 0xB0) + dst.val]))
                    if w:
                        self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                    else:
                        self._emit_bytes(bytes([src.val.addend & 0xFF]))
                elif dst.kind == "mem":
                    self._emit_bytes(bytes([0xC6 + w]))
                    self._emit_modrm_mem(0, dst, emit_relocs)
                    if w:
                        self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                    else:
                        self._emit_bytes(bytes([src.val.addend & 0xFF]))
                else:
                    raise ValueError(f"Unsupported {mnem} imm->dst: {rest}")
                return
            if src.kind == "sreg" and dst.kind == "reg16":
                self._emit_bytes(bytes([0x8C, modrm(3, src.val, dst.val)]))
                return
            if src.kind == "reg16" and dst.kind == "sreg":
                self._emit_bytes(bytes([0x8E, modrm(3, dst.val, src.val)]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind in ("reg16", "reg8"):
                # Match AT&T b16as register-to-register encoding (0x8B for %sp->%bp etc.)
                self._emit_bytes(bytes([0x8A + w, modrm(3, dst.val, src.val)]))
                return
            # Compact accumulator direct-memory: mov %ax, moffs16 (0xA3) / mov %al, moffs16 (0xA2)
            if src.kind in ("reg16", "reg8") and src.val == 0 and dst.kind == "mem" and dst.base_regs is None:
                self._emit_bytes(bytes([0xA2 + w]))
                self._emit_u16_expr(dst.disp, emit_relocs, R_DIR16)
                return
            if src.kind == "mem" and src.base_regs is None and dst.kind in ("reg16", "reg8") and dst.val == 0:
                self._emit_bytes(bytes([0xA0 + w]))
                self._emit_u16_expr(src.disp, emit_relocs, R_DIR16)
                return
            if src.kind in ("reg16", "reg8") and dst.kind == "mem":
                self._emit_bytes(bytes([0x88 + w]))
                self._emit_modrm_mem(src.val, dst, emit_relocs)
                return
            if src.kind == "mem" and dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([0x8A + w]))
                self._emit_modrm_mem(dst.val, src, emit_relocs)
                return
            raise ValueError(f"Unsupported {mnem}: {rest}")

        # XCHG
        if mnem in ("xchgb", "xchgw"):
            w = 1 if mnem == "xchgw" else 0
            src, dst = ops
            if w and src.kind == "reg16" and dst.kind == "reg16":
                if src.val == 0:
                    self._emit_bytes(bytes([0x90 + dst.val]))
                    return
                if dst.val == 0:
                    self._emit_bytes(bytes([0x90 + src.val]))
                    return
            if src.kind in ("reg16", "reg8") and dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([0x86 + w, modrm(3, src.val, dst.val)]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind == "mem":
                self._emit_bytes(bytes([0x86 + w]))
                self._emit_modrm_mem(src.val, dst, emit_relocs)
                return
            raise ValueError(f"Unsupported {mnem}: {rest}")

        # ALU (with compact 0x83 sign-extended imm8 & 0x05..0x3D %ax imm16)
        if len(mnem) >= 3 and mnem[-1] in ("b", "w") and mnem[:-1] in ALU_OPS:
            subop = ALU_OPS[mnem[:-1]]
            w = 1 if mnem[-1] == "w" else 0
            src, dst = ops
            if src.kind == "imm":
                # 16-bit sign-extended imm8 (0x83 /subop imm8) — AT&T b16as primary idiom!
                if w and src.val.sym is None and -128 <= src.val.addend <= 127:
                    if dst.kind == "reg16":
                        self._emit_bytes(bytes([0x83, modrm(3, subop, dst.val), src.val.addend & 0xFF]))
                        return
                    if dst.kind == "mem":
                        self._emit_bytes(bytes([0x83]))
                        self._emit_modrm_mem(subop, dst, emit_relocs)
                        self._emit_bytes(bytes([src.val.addend & 0xFF]))
                        return
                # Compact %al / %ax imm encoding (0x04+subop*8+w)
                if dst.kind == ("reg16" if w else "reg8") and dst.val == 0:
                    self._emit_bytes(bytes([(subop << 3) + 4 + w]))
                    if w:
                        self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                    else:
                        self._emit_bytes(bytes([src.val.addend & 0xFF]))
                    return
                if dst.kind in ("reg16", "reg8"):
                    self._emit_bytes(bytes([0x80 + w, modrm(3, subop, dst.val)]))
                elif dst.kind == "mem":
                    self._emit_bytes(bytes([0x80 + w]))
                    self._emit_modrm_mem(subop, dst, emit_relocs)
                else:
                    raise ValueError(f"Unsupported {mnem}: {rest}")
                if w:
                    self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                else:
                    self._emit_bytes(bytes([src.val.addend & 0xFF]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([(subop << 3) + w, modrm(3, src.val, dst.val)]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind == "mem":
                self._emit_bytes(bytes([(subop << 3) + w]))
                self._emit_modrm_mem(src.val, dst, emit_relocs)
                return
            if src.kind == "mem" and dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([(subop << 3) + 2 + w]))
                self._emit_modrm_mem(dst.val, src, emit_relocs)
                return
            raise ValueError(f"Unsupported {mnem}: {rest}")

        # TEST (with compact 0xA8/0xA9 for %al/%ax)
        if mnem in ("testb", "testw"):
            w = 1 if mnem == "testw" else 0
            src, dst = ops
            if src.kind == "imm":
                if dst.kind == ("reg16" if w else "reg8") and dst.val == 0:
                    self._emit_bytes(bytes([0xA8 + w]))
                    if w:
                        self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                    else:
                        self._emit_bytes(bytes([src.val.addend & 0xFF]))
                    return
                if dst.kind in ("reg16", "reg8"):
                    self._emit_bytes(bytes([0xF6 + w, modrm(3, 0, dst.val)]))
                else:
                    self._emit_bytes(bytes([0xF6 + w]))
                    self._emit_modrm_mem(0, dst, emit_relocs)
                if w:
                    self._emit_u16_expr(src.val, emit_relocs, R_DIR16)
                else:
                    self._emit_bytes(bytes([src.val.addend & 0xFF]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([0x84 + w, modrm(3, src.val, dst.val)]))
                return
            if src.kind in ("reg16", "reg8") and dst.kind == "mem":
                self._emit_bytes(bytes([0x84 + w]))
                self._emit_modrm_mem(src.val, dst, emit_relocs)
                return
            raise ValueError(f"Unsupported {mnem}: {rest}")

        # SHIFTS
        if len(mnem) >= 4 and mnem[-1] in ("b", "w") and mnem[:-1] in SHIFT_OPS:
            subop = SHIFT_OPS[mnem[:-1]]
            w = 1 if mnem[-1] == "w" else 0
            if len(ops) == 1:
                cnt_op = Operand("imm", Expr(None, 1))
                dst = ops[0]
            else:
                cnt_op, dst = ops
            if cnt_op.kind == "reg8" and cnt_op.val == 1:
                base_op = 0xD2 + w
                imm_cnt = None
            elif cnt_op.kind == "imm" and cnt_op.val.addend == 1:
                base_op = 0xD0 + w
                imm_cnt = None
            elif cnt_op.kind == "imm":
                base_op = 0xC0 + w
                imm_cnt = cnt_op.val.addend & 0xFF
            else:
                raise ValueError(f"Unsupported shift count in {mnem} {rest}")
            self._emit_bytes(bytes([base_op]))
            if dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([modrm(3, subop, dst.val)]))
            else:
                self._emit_modrm_mem(subop, dst, emit_relocs)
            if imm_cnt is not None:
                self._emit_bytes(bytes([imm_cnt]))
            return

        # UNARY
        if len(mnem) >= 4 and mnem[-1] in ("b", "w") and mnem[:-1] in UNARY_FE:
            subop = UNARY_FE[mnem[:-1]]
            w = 1 if mnem[-1] == "w" else 0
            dst = ops[0]
            if w and dst.kind == "reg16":
                self._emit_bytes(bytes([(0x40 if subop == 0 else 0x48) + dst.val]))
            elif dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([0xFE + w, modrm(3, subop, dst.val)]))
            else:
                self._emit_bytes(bytes([0xFE + w]))
                self._emit_modrm_mem(subop, dst, emit_relocs)
            return

        if len(mnem) >= 4 and mnem[-1] in ("b", "w") and mnem[:-1] in UNARY_F6:
            subop = UNARY_F6[mnem[:-1]]
            w = 1 if mnem[-1] == "w" else 0
            dst = ops[0]
            self._emit_bytes(bytes([0xF6 + w]))
            if dst.kind in ("reg16", "reg8"):
                self._emit_bytes(bytes([modrm(3, subop, dst.val)]))
            else:
                self._emit_modrm_mem(subop, dst, emit_relocs)
            return

        # PUSH / POP
        if mnem == "pushw":
            op = ops[0]
            if op.kind == "reg16":
                self._emit_bytes(bytes([0x50 + op.val]))
            elif op.kind == "sreg":
                self._emit_bytes(bytes([0x06 + (op.val << 3)]))
            elif op.kind == "imm":
                self._emit_bytes(bytes([0x68]))
                self._emit_u16_expr(op.val, emit_relocs, R_DIR16)
            elif op.kind == "mem":
                self._emit_bytes(bytes([0xFF]))
                self._emit_modrm_mem(6, op, emit_relocs)
            else:
                raise ValueError(f"Unsupported pushw: {rest}")
            return

        if mnem == "popw":
            op = ops[0]
            if op.kind == "reg16":
                self._emit_bytes(bytes([0x58 + op.val]))
            elif op.kind == "sreg":
                self._emit_bytes(bytes([0x07 + (op.val << 3)]))
            elif op.kind == "mem":
                self._emit_bytes(bytes([0x8F]))
                self._emit_modrm_mem(0, op, emit_relocs)
            else:
                raise ValueError(f"Unsupported popw: {rest}")
            return

        # LEA
        if mnem in ("leaw", "lea"):
            src, dst = ops
            self._emit_bytes(bytes([0x8D]))
            self._emit_modrm_mem(dst.val, src, emit_relocs)
            return

        # I/O
        if mnem == "inb":  self._emit_bytes(bytes([0xEC])); return
        if mnem == "inw":  self._emit_bytes(bytes([0xED])); return
        if mnem == "outb": self._emit_bytes(bytes([0xEE])); return
        if mnem == "outw": self._emit_bytes(bytes([0xEF])); return

        # INT
        if mnem == "int":
            self._emit_bytes(bytes([0xCD, ops[0].val.addend & 0xFF]))
            return

        # CALL / LCALL
        if mnem == "call":
            op = ops[0]
            if op.kind == "indir_reg16":
                self._emit_bytes(bytes([0xFF, modrm(3, 2, op.val)]))
            elif op.kind == "indir_mem":
                self._emit_bytes(bytes([0xFF]))
                self._emit_modrm_mem(2, op, emit_relocs)
            elif op.kind == "mem" and op.base_regs is None:
                self._emit_bytes(bytes([0xE8]))
                self._emit_u16_expr(op.disp, emit_relocs, R_PCRWORD)
            else:
                raise ValueError(f"Unsupported call: {rest}")
            return

        if mnem == "lcall":
            seg_op, off_op = ops
            self._emit_bytes(bytes([0x9A]))
            self._emit_u16_expr(off_op.val, emit_relocs, R_DIR16)
            self._emit_u16_expr(seg_op.val, emit_relocs, R_DIR16)
            return

        # JMP / LJMP (span-dependent short 0xEB vs near 0xE9)
        if mnem == "jmp":
            op = ops[0]
            if op.kind == "indir_reg16":
                self._emit_bytes(bytes([0xFF, modrm(3, 4, op.val)]))
            elif op.kind == "indir_mem":
                self._emit_bytes(bytes([0xFF]))
                self._emit_modrm_mem(4, op, emit_relocs)
            elif op.kind == "mem" and op.base_regs is None:
                if line_idx in self.short_branches:
                    off = self._cur_off()
                    delta = 0
                    if emit_relocs and op.disp.sym in self.labels:
                        _, loff = self.labels[op.disp.sym]
                        delta = (loff + op.disp.addend) - (off + 2)
                    self._emit_bytes(bytes([0xEB, delta & 0xFF]))
                else:
                    self._emit_bytes(bytes([0xE9]))
                    self._emit_u16_expr(op.disp, emit_relocs, R_PCRWORD)
            else:
                raise ValueError(f"Unsupported jmp: {rest}")
            return

        if mnem == "ljmp":
            seg_op, off_op = ops
            self._emit_bytes(bytes([0xEA]))
            self._emit_u16_expr(off_op.val, emit_relocs, R_DIR16)
            self._emit_u16_expr(seg_op.val, emit_relocs, R_DIR16)
            return

        # Conditional branches (span-dependent 2-byte 0x7x rel8 vs 5-byte relaxed)
        if mnem in JCC_OPS:
            op = ops[0]
            if line_idx in self.short_branches:
                off = self._cur_off()
                delta = 0
                if emit_relocs and op.disp.sym in self.labels:
                    _, loff = self.labels[op.disp.sym]
                    delta = (loff + op.disp.addend) - (off + 2)
                self._emit_bytes(bytes([JCC_OPS[mnem], delta & 0xFF]))
            else:
                inv = JCC_OPS[mnem] ^ 0x01
                self._emit_bytes(bytes([inv, 0x03, 0xE9]))
                self._emit_u16_expr(op.disp, emit_relocs, R_PCRWORD)
            return

        raise ValueError(f"Unknown 80186 instruction: {mnem} {rest}")

    def _find_branch_lines(self, lines):
        """Return list of (line_idx, sec_name, target_sym, addend) for local jmp/jcc."""
        branches = []
        for idx, raw in enumerate(lines):
            s = self._strip_line(raw)
            while ":" in s:
                ci = s.index(":")
                before = s[:ci].strip()
                if before.startswith("%") or '"' in before or " " in before or "\t" in before:
                    break
                s = s[ci + 1:].strip()
            if not s:
                continue
            parts = s.split(None, 1)
            mnem = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""
            if (mnem == "jmp" or mnem in JCC_OPS) and rest and not rest.startswith("*"):
                op = parse_operand(rest)
                if op.kind == "mem" and op.base_regs is None and op.disp.sym is not None:
                    branches.append((idx, op.disp.sym, op.disp.addend))
        return branches

    def assemble(self, src_text):
        lines = src_text.splitlines()
        branches = self._find_branch_lines(lines)

        # Iterative span-dependent branch relaxation (start optimistic: all local branches short)
        self.short_branches = set(idx for idx, _, _ in branches)
        for _iteration in range(12):
            self._init_sections()
            self.labels = {}
            branch_locs = {}
            for idx, line in enumerate(lines):
                if idx in self.short_branches:
                    # Capture exact offset before instruction (after any label on same line)
                    pass
                self._assemble_line(idx, line, record_labels=True, emit_relocs=False)
                if idx in self.short_branches:
                    # End of short branch is cur_off (2 bytes after start)
                    branch_locs[idx] = (self.cur_sec, self._cur_off())

            widened = False
            for idx, sym, addend in branches:
                if idx not in self.short_branches:
                    continue
                if sym not in self.labels:
                    self.short_branches.remove(idx)
                    widened = True
                    continue
                bsec, bend = branch_locs[idx]
                lsec, loff = self.labels[sym]
                if lsec != bsec:
                    self.short_branches.remove(idx)
                    widened = True
                    continue
                delta = (loff + addend) - bend
                if delta < -128 or delta > 127:
                    self.short_branches.remove(idx)
                    widened = True
            if not widened:
                break

        # Final pass: emit exact bytes & relocations
        self._init_sections()
        for idx, line in enumerate(lines):
            self._assemble_line(idx, line, record_labels=False, emit_relocs=True)

        cf = CoffFile(magic=self.magic, flags=F_AR32W)
        sec_num_map = {}
        for sname in self.sec_order:
            s = self.sections[sname]
            if s.size > 0 or s.relocs or sname in (".text", ".data", ".bss"):
                cf.sections.append(s)
                sec_num_map[sname] = len(cf.sections)

        for name, (sname, off) in self.labels.items():
            if name in self.globals or name in self.sym_indices:
                idx = self._get_sym_idx(name)
                sym = self.symbols[idx]
                sym.value = off
                sym.scnum = sec_num_map.get(sname, 0)
                sym.sclass = C_EXT if name in self.globals else C_STAT

        cf.symbols = self.symbols
        return cf


def assemble_file(in_path, out_path, magic=B16MAGIC):
    with open(in_path, "r", encoding="utf-8") as f:
        src = f.read()
    asm = Assembler(magic=magic)
    cf = asm.assemble(src)
    with open(out_path, "wb") as f:
        f.write(cf.to_bytes())


def main():
    ap = argparse.ArgumentParser(description="AT&T SVR3 SGS 80186 Assembler (i186as)")
    ap.add_argument("input", help="Input .s assembly file")
    ap.add_argument("-o", "--output", help="Output .o COFF file")
    ap.add_argument("--x86", action="store_true", help="Emit X86MAGIC (0x0148) instead of B16MAGIC (0x0142)")
    args = ap.parse_args()
    out = args.output or (os.path.splitext(args.input)[0] + ".o")
    magic = X86MAGIC if args.x86 else B16MAGIC
    assemble_file(args.input, out, magic=magic)


if __name__ == "__main__":
    main()
