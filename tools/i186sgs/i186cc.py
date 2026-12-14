#!/usr/bin/env python3
"""AT&T SVR3 SGS 16-bit Intel 80186 K&R C Compiler (i186cc).

Preprocesses, parses, and compiles 16-bit K&R C (ILP16/LP32: char=1,
short=int=ptr=2, long=4) into AT&T-syntax Intel 80186 assembly (.s),
and optionally invokes i186as and i186ld to produce B16MAGIC / X86MAGIC
COFF object files and 3B2 CIO pump executables.
"""

import argparse
import os
import re
import sys

# =========================================================================
# 1. Preprocessor
# =========================================================================

def strip_comments(src):
    out = []
    i = 0
    n = len(src)
    in_str = None
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == in_str:
                in_str = None
            i += 1
        elif c in ('"', "'"):
            in_str = c
            out.append(c)
            i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
        elif c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


class Preprocessor:
    def __init__(self, include_dirs=None, defines=None):
        self.include_dirs = list(include_dirs or [])
        self.macros = {}  # name -> (params_or_None, body)
        for d in (defines or []):
            if "=" in d:
                k, v = d.split("=", 1)
                self.macros[k] = (None, v)
            else:
                self.macros[d] = (None, "1")

    def _expand_line(self, line, depth=0):
        if depth > 16:
            return line
        out = []
        i = 0
        n = len(line)
        changed = False
        while i < n:
            c = line[i]
            if c in ('"', "'"):
                q = c
                j = i + 1
                while j < n:
                    if line[j] == "\\" and j + 1 < n:
                        j += 2
                    elif line[j] == q:
                        j += 1
                        break
                    else:
                        j += 1
                out.append(line[i:j])
                i = j
            elif c.isalpha() or c == "_":
                j = i + 1
                while j < n and (line[j].isalnum() or line[j] == "_"):
                    j += 1
                ident = line[i:j]
                if ident in self.macros:
                    params, body = self.macros[ident]
                    if params is None:
                        out.append(body)
                        changed = True
                        i = j
                        continue
                    # Function-like macro
                    k = j
                    while k < n and line[k] in " \t":
                        k += 1
                    if k < n and line[k] == "(":
                        args = []
                        cur = []
                        pdepth = 1
                        k += 1
                        while k < n and pdepth > 0:
                            ch = line[k]
                            if ch == "(":
                                pdepth += 1
                                cur.append(ch)
                            elif ch == ")":
                                pdepth -= 1
                                if pdepth == 0:
                                    args.append("".join(cur).strip())
                                else:
                                    cur.append(ch)
                            elif ch == "," and pdepth == 1:
                                args.append("".join(cur).strip())
                                cur = []
                            else:
                                cur.append(ch)
                            k += 1
                        rep = body
                        for pname, aval in zip(params, args):
                            rep = re.sub(r"\b" + re.escape(pname) + r"\b", lambda _: aval, rep)
                        out.append(rep)
                        changed = True
                        i = k
                        continue
                out.append(ident)
                i = j
            else:
                out.append(c)
                i += 1
        res = "".join(out)
        if changed:
            return self._expand_line(res, depth + 1)
        return res

    def preprocess(self, path):
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = f.read()
        raw = raw.replace("\\\n", " ")
        raw = strip_comments(raw)
        lines = raw.splitlines()
        out = []
        cond_stack = []  # list of bool (active)
        cur_dir = os.path.dirname(os.path.abspath(path))

        for line in lines:
            s = line.strip()
            if s.startswith("#"):
                m = re.match(r"#\s*([a-zA-Z_]+)\s*(.*)", s)
                if not m:
                    continue
                cmd, arg = m.group(1), m.group(2).strip()
                active = all(cond_stack)
                if cmd == "ifdef":
                    cond_stack.append(active and (arg in self.macros))
                elif cmd == "ifndef":
                    cond_stack.append(active and (arg not in self.macros))
                elif cmd == "if":
                    val = self._expand_line(arg)
                    try:
                        cond = bool(eval(val, {"__builtins__": {}}, {}))
                    except Exception:
                        cond = False
                    cond_stack.append(active and cond)
                elif cmd == "else":
                    if cond_stack:
                        parent = all(cond_stack[:-1])
                        cond_stack[-1] = parent and (not cond_stack[-1])
                elif cmd == "endif":
                    if cond_stack:
                        cond_stack.pop()
                elif not active:
                    continue
                elif cmd == "define":
                    mf = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*(.*)", arg)
                    if mf:
                        params = [p.strip() for p in mf.group(2).split(",") if p.strip()]
                        self.macros[mf.group(1)] = (params, mf.group(3).strip())
                    else:
                        mo = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*(.*)", arg)
                        if mo:
                            self.macros[mo.group(1)] = (None, mo.group(2).strip())
                elif cmd == "undef":
                    self.macros.pop(arg.split()[0], None)
                elif cmd == "include":
                    mi = re.match(r'["<]([^">]+)[">]', arg)
                    if mi:
                        inc_name = mi.group(1)
                        found = None
                        for d in [cur_dir] + self.include_dirs:
                            cand = os.path.join(d, inc_name)
                            if os.path.isfile(cand):
                                found = cand
                                break
                        if found:
                            out.append(self.preprocess(found))
                elif cmd in ("ident", "pragma", "line"):
                    pass
                continue

            if not all(cond_stack):
                continue
            out.append(self._expand_line(line))
        return "\n".join(out)


# =========================================================================
# 2. Lexer
# =========================================================================

KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "int", "long", "register", "return", "short", "signed", "sizeof",
    "static", "struct", "switch", "typedef", "union", "unsigned", "void",
    "volatile", "while",
}

TOKEN_RE = re.compile(r"""
    (?P<WS>\s+)
  | (?P<HEX>0[xX][0-9a-fA-F]+[uUlL]*)
  | (?P<OCT>0[0-7]+[uUlL]*)
  | (?P<DEC>[0-9]+[uUlL]*)
  | (?P<STR>"(?:\\.|[^"\\])*")
  | (?P<CHR>'(?:\\.|[^'\\])*')
  | (?P<ID>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<OP><<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|[(){}\[\];,.:?~+\-*/%&|^!<>=])
""", re.X)


def tokenize(src):
    toks = []
    pos = 0
    n = len(src)
    while pos < n:
        m = TOKEN_RE.match(src, pos)
        if not m:
            snippet = src[pos:pos+40]
            raise SyntaxError(f"Unexpected character at {pos}: {snippet!r}")
        pos = m.end()
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "WS":
            continue
        if kind == "ID" and val in KEYWORDS:
            kind = "KW"
        elif kind in ("HEX", "OCT", "DEC"):
            clean = val.rstrip("uUlL")
            is_long = ("l" in val.lower())
            base = 16 if kind == "HEX" else (8 if kind == "OCT" else 10)
            toks.append(("NUM", (int(clean, base), is_long)))
            continue
        elif kind == "CHR":
            inner = val[1:-1]
            if inner.startswith("\\"):
                esc = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "'": 39, '"': 34}
                if inner[1] in esc:
                    cv = esc[inner[1]]
                elif inner[1] == "x":
                    cv = int(inner[2:], 16)
                else:
                    cv = ord(inner[1])
            else:
                cv = ord(inner[0])
            toks.append(("NUM", (cv, False)))
            continue
        elif kind == "STR":
            # Concatenate adjacent string literals
            if toks and toks[-1][0] == "STR":
                toks[-1] = ("STR", toks[-1][1][:-1] + val[1:])
                continue
        toks.append((kind, val))
    toks.append(("EOF", ""))
    return toks


# =========================================================================
# 3. Type System (16-bit Intel 80186: char=1, short=int=ptr=2, long=4)
# =========================================================================

class CType:
    def __init__(self, kind, size, signed=True, base=None, array_len=None, struct_name=None):
        self.kind = kind            # 'void','char','short','int','long','ptr','array','struct','func'
        self.size = size            # total bytes
        self.signed = signed
        self.base = base            # for ptr/array/func
        self.array_len = array_len  # int for array
        self.struct_name = struct_name

    def is_ptr_or_array(self):
        return self.kind in ("ptr", "array")

    def elem_size(self):
        if self.base:
            return max(1, self.base.size)
        return 1

    def decay(self):
        if self.kind == "array":
            return CType("ptr", 2, False, base=self.base)
        return self


T_VOID   = CType("void", 0, False)
T_CHAR   = CType("char", 1, True)
T_UCHAR  = CType("char", 1, False)
T_SHORT  = CType("short", 2, True)
T_USHORT = CType("short", 2, False)
T_INT    = CType("int", 2, True)
T_UINT   = CType("int", 2, False)
T_LONG   = CType("long", 4, True)
T_ULONG  = CType("long", 4, False)


# =========================================================================
# 4. Parser & Direct 80186 Code Generator
# =========================================================================

class Compiler:
    def __init__(self):
        self.toks = []
        self.pos = 0
        self.typedefs = {}   # name -> CType
        self.structs = {}    # name -> (total_size, {field: (offset, CType)})
        self.globals = {}    # name -> CType
        self.locals = {}     # name -> (bp_offset, CType)
        self.local_off = 0
        self.asm_text = []
        self.asm_data = []
        self.asm_bss = []
        self.str_lits = {}   # raw_str -> label
        self.lbl_cnt = 0
        self.break_stack = []
        self.cont_stack = []
        self.cur_fn_ret_lbl = None
        self.cur_fn_name = None

    def new_lbl(self, pfx=".L"):
        self.lbl_cnt += 1
        return f"{pfx}{self.lbl_cnt}"

    def emit(self, s):
        self.asm_text.append(s)

    def peek(self, off=0):
        idx = self.pos + off
        if idx < len(self.toks):
            return self.toks[idx]
        return ("EOF", "")

    def match(self, kind, val=None):
        tk, tv = self.peek()
        if tk == kind and (val is None or tv == val):
            self.pos += 1
            return tv
        return None

    def expect(self, kind, val=None):
        tk, tv = self.peek()
        if tk == kind and (val is None or tv == val):
            self.pos += 1
            return tv
        ctx = self.toks[max(0, self.pos-4):self.pos+6]
        raise SyntaxError(f"Expected ({kind}, {val!r}), got ({tk}, {tv!r}) near {ctx}")

    def is_type_start(self, off=0):
        tk, tv = self.peek(off)
        if tk == "KW" and tv in (
            "void", "char", "short", "int", "long", "signed", "unsigned",
            "struct", "union", "enum", "volatile", "const", "register",
            "static", "extern", "auto", "typedef",
        ):
            return True
        if tk == "ID" and tv in self.typedefs:
            return True
        return False

    def parse_base_type(self):
        storage = None
        signed = True
        unsigned_seen = False
        long_seen = False
        short_seen = False
        base = None

        while True:
            tk, tv = self.peek()
            if tk == "KW" and tv in ("static", "extern", "register", "auto", "typedef"):
                storage = tv
                self.pos += 1
            elif tk == "KW" and tv in ("volatile", "const"):
                self.pos += 1
            elif tk == "KW" and tv == "unsigned":
                unsigned_seen = True
                signed = False
                self.pos += 1
            elif tk == "KW" and tv == "signed":
                signed = True
                self.pos += 1
            elif tk == "KW" and tv == "long":
                long_seen = True
                self.pos += 1
            elif tk == "KW" and tv == "short":
                short_seen = True
                self.pos += 1
            elif tk == "KW" and tv == "void":
                base = T_VOID
                self.pos += 1
            elif tk == "KW" and tv == "char":
                base = T_UCHAR if unsigned_seen else T_CHAR
                self.pos += 1
            elif tk == "KW" and tv == "int":
                base = T_INT
                self.pos += 1
            elif tk == "KW" and tv in ("struct", "union"):
                is_union = (tv == "union")
                self.pos += 1
                sname = None
                if self.peek()[0] == "ID":
                    sname = self.expect("ID")
                if self.match("OP", "{"):
                    fields = {}
                    off = 0
                    max_sz = 0
                    while not self.match("OP", "}"):
                        _, ft = self.parse_base_type()
                        while True:
                            fname, ftype = self.parse_declarator(ft)
                            if not is_union:
                                fields[fname] = (off, ftype)
                                off += ftype.size
                            else:
                                fields[fname] = (0, ftype)
                                max_sz = max(max_sz, ftype.size)
                            if not self.match("OP", ","):
                                break
                        self.expect("OP", ";")
                    total = max_sz if is_union else off
                    if sname:
                        self.structs[sname] = (total, fields)
                    else:
                        sname = self.new_lbl("_anon_s")
                        self.structs[sname] = (total, fields)
                    base = CType("struct", total, False, struct_name=sname)
                else:
                    sz = self.structs[sname][0] if sname in self.structs else 2
                    base = CType("struct", sz, False, struct_name=sname)
            elif tk == "ID" and tv in self.typedefs and base is None:
                base = self.typedefs[tv]
                self.pos += 1
            else:
                break

        if base is None:
            if long_seen:
                base = T_ULONG if unsigned_seen else T_LONG
            elif short_seen:
                base = T_USHORT if unsigned_seen else T_SHORT
            else:
                base = T_UINT if unsigned_seen else T_INT
        elif base.kind == "int":
            if long_seen:
                base = T_ULONG if unsigned_seen else T_LONG
            elif short_seen:
                base = T_USHORT if unsigned_seen else T_SHORT
            elif unsigned_seen:
                base = T_UINT
        elif base.kind == "char" and unsigned_seen:
            base = T_UCHAR
        return storage, base

    def parse_declarator(self, base_type):
        t = base_type
        while self.match("OP", "*"):
            while self.peek()[0] == "KW" and self.peek()[1] in ("volatile", "const"):
                self.pos += 1
            t = CType("ptr", 2, False, base=t)

        name = None
        is_fn_ptr = False
        if self.match("OP", "("):
            if self.match("OP", "*"):
                is_fn_ptr = True
                if self.peek()[0] == "ID":
                    name = self.expect("ID")
            elif self.peek()[0] == "ID":
                name = self.expect("ID")
            self.expect("OP", ")")
            if is_fn_ptr:
                t = CType("ptr", 2, False, base=t)
        elif self.peek()[0] == "ID":
            name = self.expect("ID")

        # Postfix array dims or function parens
        dims = []
        while True:
            if self.match("OP", "["):
                if self.match("OP", "]"):
                    dims.append(None)
                else:
                    n = self.parse_const_expr()
                    self.expect("OP", "]")
                    dims.append(n)
            elif self.match("OP", "("):
                # Skip parameter list in prototypes / fn ptrs
                depth = 1
                while depth > 0 and self.peek()[0] != "EOF":
                    if self.match("OP", "("): depth += 1
                    elif self.match("OP", ")"): depth -= 1
                    else: self.pos += 1
                if not is_fn_ptr:
                    t = CType("func", 2, False, base=t)
            else:
                break

        for d in reversed(dims):
            cnt = d if d is not None else 1
            t = CType("array", cnt * max(1, t.size), False, base=t, array_len=d)
        return name, t

    def parse_const_expr(self):
        return self._const_or()

    def _const_or(self):
        v = self._const_xor()
        while self.match("OP", "|"):
            v |= self._const_xor()
        return v

    def _const_xor(self):
        v = self._const_and()
        while self.match("OP", "^"):
            v ^= self._const_and()
        return v

    def _const_and(self):
        v = self._const_shift()
        while self.match("OP", "&"):
            v &= self._const_shift()
        return v

    def _const_shift(self):
        v = self._const_add()
        while True:
            if self.match("OP", "<<"): v <<= self._const_add()
            elif self.match("OP", ">>"): v >>= self._const_add()
            else: break
        return v

    def _const_add(self):
        v = self._const_mul()
        while True:
            if self.match("OP", "+"): v += self._const_mul()
            elif self.match("OP", "-"): v -= self._const_mul()
            else: break
        return v

    def _const_mul(self):
        v = self._const_unary()
        while True:
            if self.match("OP", "*"): v *= self._const_unary()
            elif self.match("OP", "/"): v //= self._const_unary()
            elif self.match("OP", "%"): v %= self._const_unary()
            else: break
        return v

    def _const_unary(self):
        if self.match("OP", "-"): return -self._const_unary()
        if self.match("OP", "+"): return self._const_unary()
        if self.match("OP", "~"): return ~self._const_unary()
        if self.match("OP", "("):
            v = self.parse_const_expr()
            self.expect("OP", ")")
            return v
        if self.peek()[0] == "NUM":
            return self.expect("NUM")[0]
        raise SyntaxError(f"Expected constant expression, got {self.peek()}")

    def _intern_string(self, raw_str):
        if raw_str not in self.str_lits:
            lbl = self.new_lbl(".LC")
            self.str_lits[raw_str] = lbl
            self.asm_data.append(f"{lbl}:")
            self.asm_data.append(f"\t.string\t{raw_str}")
        return self.str_lits[raw_str]

    def _emit_global_def(self, name, ctype, storage, init_toks=None):
        self.globals[name] = ctype
        if storage == "extern":
            return
        is_global = (storage != "static")
        if init_toks is None:
            if is_global:
                self.asm_bss.append(f"\t.comm\t{name},{max(1, ctype.size)}")
            else:
                self.asm_bss.append("\t.bss")
                if ctype.size >= 2:
                    self.asm_bss.append("\t.align\t2")
                self.asm_bss.append(f"{name}:")
                self.asm_bss.append(f"\t.space\t{max(1, ctype.size)}")
        else:
            self.asm_data.append("\t.data")
            if ctype.size >= 2:
                self.asm_data.append("\t.align\t2")
            if is_global:
                self.asm_data.append(f"\t.globl\t{name}")
            self.asm_data.append(f"{name}:")
            if isinstance(init_toks, str):
                self.asm_data.append(f"\t.string\t{init_toks}")
            elif isinstance(init_toks, list):
                esz = ctype.base.size if ctype.kind == "array" and ctype.base else ctype.size
                for v in init_toks:
                    if esz == 1: self.asm_data.append(f"\t.byte\t{v & 0xFF}")
                    elif esz == 4: self.asm_data.append(f"\t.long\t{v & 0xFFFFFFFF}")
                    else: self.asm_data.append(f"\t.word\t{v & 0xFFFF}")
            else:
                if ctype.size == 1: self.asm_data.append(f"\t.byte\t{init_toks & 0xFF}")
                elif ctype.size == 4: self.asm_data.append(f"\t.long\t{init_toks & 0xFFFFFFFF}")
                else: self.asm_data.append(f"\t.word\t{init_toks & 0xFFFF}")

    def compile(self, src):
        self.toks = tokenize(src)
        self.pos = 0
        while self.peek()[0] != "EOF":
            self.parse_top_level()

        opt_text = peephole_optimize(self.asm_text)
        out = ["\t.text"]
        out.extend(opt_text)
        if self.asm_data:
            out.append("\t.data")
            out.extend(self.asm_data)
        if self.asm_bss:
            out.extend(self.asm_bss)
        return "\n".join(out) + "\n"

    def parse_top_level(self):
        if self.match("OP", ";"):
            return
        storage, base = self.parse_base_type()
        if self.match("OP", ";"):
            return

        if storage == "typedef":
            while True:
                name, t = self.parse_declarator(base)
                if name:
                    self.typedefs[name] = t
                if not self.match("OP", ","):
                    break
            self.expect("OP", ";")
            return

        # Peek for function definition vs global declaration
        save_pos = self.pos
        # Parse declarator carefully: could be K&R func(a, b) int a; int b; { ... }
        t = base
        while self.match("OP", "*"):
            t = CType("ptr", 2, False, base=t)
        if self.peek()[0] == "ID" and self.peek(1) == ("OP", "("):
            fname = self.expect("ID")
            self.expect("OP", "(")
            params = []
            # Check K&R param names or ANSI typed params
            if not self.match("OP", ")"):
                while True:
                    if self.is_type_start():
                        _, pt = self.parse_base_type()
                        pname, pt = self.parse_declarator(pt)
                        params.append((pname, pt))
                    elif self.peek()[0] == "ID":
                        params.append((self.expect("ID"), T_INT))
                    if not self.match("OP", ","):
                        break
                self.expect("OP", ")")
            # Forward declaration?
            if self.match("OP", ";"):
                self.globals[fname] = CType("func", 2, False, base=t)
                return
            if self.match("OP", ","):
                # Multiple forward decls on same line
                self.globals[fname] = CType("func", 2, False, base=t)
                while not self.match("OP", ";"):
                    self.pos += 1
                return
            # K&R parameter type declarations before '{'
            pmap = {pn: pt for pn, pt in params if pn}
            while self.peek() != ("OP", "{"):
                _, pt = self.parse_base_type()
                while True:
                    pn, ptype = self.parse_declarator(pt)
                    if pn:
                        pmap[pn] = ptype.decay()
                    if not self.match("OP", ","):
                        break
                self.expect("OP", ";")
            resolved_params = [(pn, pmap.get(pn, T_INT)) for pn, _ in params if pn]
            self.globals[fname] = CType("func", 2, False, base=t)
            self.parse_function(fname, t, storage, resolved_params)
            return

        # Global variable declaration(s)
        self.pos = save_pos
        while True:
            name, vtype = self.parse_declarator(base)
            init = None
            if self.match("OP", "="):
                if self.peek()[0] == "STR":
                    init = self.expect("STR")
                elif self.match("OP", "{"):
                    vals = []
                    while not self.match("OP", "}"):
                        vals.append(self.parse_const_expr())
                        self.match("OP", ",")
                    init = vals
                    if vtype.kind == "array" and vtype.array_len is None:
                        vtype = CType("array", len(vals) * vtype.base.size, False, base=vtype.base, array_len=len(vals))
                else:
                    init = self.parse_const_expr()
            if name:
                self._emit_global_def(name, vtype, storage, init)
            if not self.match("OP", ","):
                break
        self.expect("OP", ";")

    def parse_function(self, fname, ret_type, storage, params):
        self.locals = {}
        self.local_off = 0
        self.cur_fn_name = fname
        self.cur_fn_ret_lbl = self.new_lbl(f".Lret_{fname}_")

        # Parameters start at +4(%bp) (after saved BP and near return IP)
        poff = 4
        for pname, ptype in params:
            self.locals[pname] = (poff, ptype)
            poff += 4 if ptype.size == 4 else 2

        # Save insertion point for frame size
        if storage != "static":
            self.emit(f"\t.globl\t{fname}")
        self.emit(f"{fname}:")
        self.emit("\tpushw\t%bp")
        self.emit("\tmovw\t%sp,%bp")
        frame_idx = len(self.asm_text)
        self.emit("\t/FRAME_PLACEHOLDER")

        self.parse_compound_stmt(is_func_body=True)

        frame_sz = (-self.local_off + 1) & ~1
        if frame_sz > 0:
            self.asm_text[frame_idx] = f"\tsubw\t${frame_sz},%sp"
        else:
            self.asm_text[frame_idx] = "\t/ no locals"

        self.emit(f"{self.cur_fn_ret_lbl}:")
        if frame_sz > 0:
            self.emit("\tmovw\t%bp,%sp")
        self.emit("\tpopw\t%bp")
        self.emit("\tret")

    def parse_compound_stmt(self, is_func_body=False):
        self.expect("OP", "{")
        # Local declarations at start of block
        while self.is_type_start():
            # Guard against label or statement starting with typedef-like ID followed by ':'
            if self.peek()[0] == "ID" and self.peek(1) == ("OP", ":"):
                break
            storage, base = self.parse_base_type()
            while True:
                lname, ltype = self.parse_declarator(base)
                if storage == "static":
                    sname = f"{self.cur_fn_name}_{lname}"
                    self._emit_global_def(sname, ltype, "static", None)
                    self.locals[lname] = (sname, ltype)
                else:
                    sz = (ltype.size + 1) & ~1
                    self.local_off -= max(2, sz)
                    self.locals[lname] = (self.local_off, ltype)
                if self.match("OP", "="):
                    et = self.gen_expr()
                    self._store_local(lname, ltype, et)
                if not self.match("OP", ","):
                    break
            self.expect("OP", ";")

        while not self.match("OP", "}"):
            self.parse_stmt()

    def _store_local(self, lname, ltype, val_type):
        loc, _ = self.locals[lname]
        if isinstance(loc, str):
            if ltype.size == 1:
                self.emit(f"\tmovb\t%al,{loc}")
            elif ltype.size == 4:
                self._widen_to_32(val_type)
                self.emit(f"\tmovw\t%ax,{loc}")
                self.emit(f"\tmovw\t%dx,{loc}+2")
            else:
                self.emit(f"\tmovw\t%ax,{loc}")
        else:
            if ltype.size == 1:
                self.emit(f"\tmovb\t%al,{loc}(%bp)")
            elif ltype.size == 4:
                self._widen_to_32(val_type)
                self.emit(f"\tmovw\t%ax,{loc}(%bp)")
                self.emit(f"\tmovw\t%dx,{loc+2}(%bp)")
            else:
                self.emit(f"\tmovw\t%ax,{loc}(%bp)")

    def _widen_to_32(self, t):
        if t.size == 4:
            return
        if t.size == 1:
            if t.signed:
                self.emit("\tcbw")
            else:
                self.emit("\txorb\t%ah,%ah")
        if t.signed:
            self.emit("\tcwd")
        else:
            self.emit("\txorw\t%dx,%dx")

    def _test_ax_zero(self, t, jz_lbl):
        if t.size == 4:
            self.emit("\torw\t%dx,%ax")
        elif t.size == 1:
            self.emit("\ttestb\t%al,%al")
        else:
            self.emit("\ttestw\t%ax,%ax")
        self.emit(f"\tje\t{jz_lbl}")

    def parse_stmt(self):
        if self.match("OP", ";"):
            return
        if self.peek() == ("OP", "{"):
            self.parse_compound_stmt()
            return
        if self.match("KW", "if"):
            self.expect("OP", "(")
            t = self.gen_expr()
            self.expect("OP", ")")
            lelse = self.new_lbl()
            lend = self.new_lbl()
            self._test_ax_zero(t, lelse)
            self.parse_stmt()
            if self.match("KW", "else"):
                self.emit(f"\tjmp\t{lend}")
                self.emit(f"{lelse}:")
                self.parse_stmt()
                self.emit(f"{lend}:")
            else:
                self.emit(f"{lelse}:")
            return
        if self.match("KW", "while"):
            ltop = self.new_lbl()
            lend = self.new_lbl()
            self.break_stack.append(lend)
            self.cont_stack.append(ltop)
            self.emit(f"{ltop}:")
            self.expect("OP", "(")
            t = self.gen_expr()
            self.expect("OP", ")")
            self._test_ax_zero(t, lend)
            self.parse_stmt()
            self.emit(f"\tjmp\t{ltop}")
            self.emit(f"{lend}:")
            self.break_stack.pop()
            self.cont_stack.pop()
            return
        if self.match("KW", "do"):
            ltop = self.new_lbl()
            lcond = self.new_lbl()
            lend = self.new_lbl()
            self.break_stack.append(lend)
            self.cont_stack.append(lcond)
            self.emit(f"{ltop}:")
            self.parse_stmt()
            self.emit(f"{lcond}:")
            self.expect("KW", "while")
            self.expect("OP", "(")
            t = self.gen_expr()
            self.expect("OP", ")")
            self.expect("OP", ";")
            if t.size == 4:
                self.emit("\torw\t%dx,%ax")
            elif t.size == 1:
                self.emit("\ttestb\t%al,%al")
            else:
                self.emit("\ttestw\t%ax,%ax")
            self.emit(f"\tjne\t{ltop}")
            self.emit(f"{lend}:")
            self.break_stack.pop()
            self.cont_stack.pop()
            return
        if self.match("KW", "for"):
            self.expect("OP", "(")
            if not self.match("OP", ";"):
                self.gen_expr()
                self.expect("OP", ";")
            lcond = self.new_lbl()
            lbody = self.new_lbl()
            lstep = self.new_lbl()
            lend = self.new_lbl()
            self.emit(f"{lcond}:")
            if not self.match("OP", ";"):
                t = self.gen_expr()
                self._test_ax_zero(t, lend)
                self.expect("OP", ";")
            self.emit(f"\tjmp\t{lbody}")
            self.emit(f"{lstep}:")
            if not self.match("OP", ")"):
                self.gen_expr()
                self.expect("OP", ")")
            self.emit(f"\tjmp\t{lcond}")
            self.emit(f"{lbody}:")
            self.break_stack.append(lend)
            self.cont_stack.append(lstep)
            self.parse_stmt()
            self.emit(f"\tjmp\t{lstep}")
            self.emit(f"{lend}:")
            self.break_stack.pop()
            self.cont_stack.pop()
            return
        if self.match("KW", "switch"):
            self.expect("OP", "(")
            self.gen_expr()
            self.expect("OP", ")")
            self.emit("\tpushw\t%ax")
            ldisp = self.new_lbl()
            lend = self.new_lbl()
            self.emit(f"\tjmp\t{ldisp}")
            self.break_stack.append(lend)
            cases = []
            default_lbl = None
            self.expect("OP", "{")
            while not self.match("OP", "}"):
                if self.match("KW", "case"):
                    val = self.parse_const_expr()
                    self.expect("OP", ":")
                    clbl = self.new_lbl()
                    cases.append((val, clbl))
                    self.emit(f"{clbl}:")
                elif self.match("KW", "default"):
                    self.expect("OP", ":")
                    default_lbl = self.new_lbl()
                    self.emit(f"{default_lbl}:")
                else:
                    self.parse_stmt()
            self.emit(f"\tjmp\t{lend}")
            self.emit(f"{ldisp}:")
            self.emit("\tpopw\t%ax")
            for val, clbl in cases:
                self.emit(f"\tcmpw\t${val & 0xFFFF},%ax")
                self.emit(f"\tje\t{clbl}")
            if default_lbl:
                self.emit(f"\tjmp\t{default_lbl}")
            self.emit(f"{lend}:")
            self.break_stack.pop()
            return
        if self.match("KW", "break"):
            self.expect("OP", ";")
            self.emit(f"\tjmp\t{self.break_stack[-1]}")
            return
        if self.match("KW", "continue"):
            self.expect("OP", ";")
            self.emit(f"\tjmp\t{self.cont_stack[-1]}")
            return
        if self.match("KW", "return"):
            if not self.match("OP", ";"):
                self.gen_expr()
                self.expect("OP", ";")
            self.emit(f"\tjmp\t{self.cur_fn_ret_lbl}")
            return
        if self.match("KW", "goto"):
            lbl = self.expect("ID")
            self.expect("OP", ";")
            self.emit(f"\tjmp\t.Lu_{self.cur_fn_name}_{lbl}")
            return
        if self.peek()[0] == "ID" and self.peek(1) == ("OP", ":"):
            lbl = self.expect("ID")
            self.expect("OP", ":")
            self.emit(f".Lu_{self.cur_fn_name}_{lbl}:")
            self.parse_stmt()
            return

        self.gen_expr()
        self.expect("OP", ";")

    # =====================================================================
    # Expression Evaluator (result in %ax / %al / %dx:%ax)
    # =====================================================================

    def gen_expr(self):
        t = self.gen_assign()
        while self.match("OP", ","):
            t = self.gen_assign()
        return t

    def _try_lvalue_addr(self):
        """Parse an lvalue and emit its 16-bit address into %ax; returns CType or None."""
        save_pos = self.pos
        save_len = len(self.asm_text)
        try:
            t = self._gen_lvalue()
            return t
        except Exception:
            self.pos = save_pos
            del self.asm_text[save_len:]
            return None

    def _gen_lvalue(self):
        if self.match("OP", "*"):
            t = self.gen_unary()
            if t.kind in ("ptr", "array") and t.base:
                return t.base
            return T_INT
        if self.match("OP", "("):
            t = self._gen_lvalue()
            self.expect("OP", ")")
        elif self.peek()[0] == "ID":
            name = self.expect("ID")
            if name in self.locals:
                loc, t = self.locals[name]
                if isinstance(loc, str):
                    self.emit(f"\tmovw\t${loc},%ax")
                else:
                    self.emit(f"\tleaw\t{loc}(%bp),%ax")
            elif name in self.globals:
                t = self.globals[name]
                self.emit(f"\tmovw\t${name},%ax")
            else:
                t = T_INT
                self.emit(f"\tmovw\t${name},%ax")
        else:
            raise ValueError("Not an lvalue")

        # Postfix [] . ->
        while True:
            if self.match("OP", "["):
                if t.kind == "ptr":
                    self.emit("\tmovw\t%ax,%bx")
                    self.emit("\tmovw\t(%bx),%ax")
                self.emit("\tpushw\t%ax")
                self.gen_expr()
                self.expect("OP", "]")
                elem_t = t.base if t.base else T_INT
                esz = max(1, elem_t.size)
                if esz == 2:
                    self.emit("\tshlw\t$1,%ax")
                elif esz == 4:
                    self.emit("\tshlw\t$2,%ax")
                elif esz != 1:
                    self.emit(f"\tmovw\t${esz},%cx")
                    self.emit("\timulw\t%cx")
                self.emit("\tpopw\t%bx")
                self.emit("\taddw\t%bx,%ax")
                t = elem_t
            elif self.match("OP", "."):
                fld = self.expect("ID")
                foff, ft = self._lookup_field(t, fld)
                if foff:
                    self.emit(f"\taddw\t${foff},%ax")
                t = ft
            elif self.match("OP", "->"):
                fld = self.expect("ID")
                self.emit("\tmovw\t%ax,%bx")
                self.emit("\tmovw\t(%bx),%ax")
                st = t.base if t.base else t
                foff, ft = self._lookup_field(st, fld)
                if foff:
                    self.emit(f"\taddw\t${foff},%ax")
                t = ft
            else:
                break
        return t

    def _lookup_field(self, stype, fld):
        if stype.struct_name and stype.struct_name in self.structs:
            _, fields = self.structs[stype.struct_name]
            if fld in fields:
                return fields[fld]
        # Fallback: search any struct with this field
        for _, (_, fields) in self.structs.items():
            if fld in fields:
                return fields[fld]
        return (0, T_INT)

    def _load_from_bx(self, t):
        if t.kind == "array":
            self.emit("\tmovw\t%bx,%ax")
            return t.decay()
        if t.size == 1:
            self.emit("\tmovb\t(%bx),%al")
            if t.signed:
                self.emit("\tcbw")
            else:
                self.emit("\txorb\t%ah,%ah")
        elif t.size == 4:
            self.emit("\tmovw\t(%bx),%ax")
            self.emit("\tmovw\t2(%bx),%dx")
        else:
            self.emit("\tmovw\t(%bx),%ax")
        return t

    def _store_to_bx(self, t, val_t):
        if t.size == 1:
            self.emit("\tmovb\t%al,(%bx)")
        elif t.size == 4:
            self._widen_to_32(val_t)
            self.emit("\tmovw\t%ax,(%bx)")
            self.emit("\tmovw\t%dx,2(%bx)")
        else:
            self.emit("\tmovw\t%ax,(%bx)")

    def gen_assign(self):
        save_pos = self.pos
        save_len = len(self.asm_text)
        lt = self._try_lvalue_addr()
        if lt is not None and self.peek()[0] == "OP" and self.peek()[1] in (
            "=", "+=", "-=", "&=", "|=", "^=", "<<=", ">>=", "*=", "/=", "%="
        ):
            op = self.expect("OP")
            self.emit("\tpushw\t%ax")
            if op == "=":
                rt = self.gen_assign()
                self.emit("\tpopw\t%bx")
                self._store_to_bx(lt, rt)
                return lt
            # Compound assignment
            self.emit("\tmovw\t%ax,%bx")
            self._load_from_bx(lt)
            if lt.size == 4:
                self.emit("\tpushw\t%dx")
                self.emit("\tpushw\t%ax")
                rt = self.gen_assign()
                self._widen_to_32(rt)
                self.emit("\tmovw\t%ax,%cx")
                self.emit("\tmovw\t%dx,%si")
                self.emit("\tpopw\t%ax")
                self.emit("\tpopw\t%dx")
                self._emit_binop32(op[:-1])
                self.emit("\tpopw\t%bx")
                self._store_to_bx(lt, T_ULONG)
                return lt
            self.emit("\tpushw\t%ax")
            rt = self.gen_assign()
            if lt.kind == "ptr" and op in ("+=", "-=") and lt.elem_size() > 1:
                self.emit(f"\tmovw\t${lt.elem_size()},%cx")
                self.emit("\timulw\t%cx")
            self.emit("\tmovw\t%ax,%cx")
            self.emit("\tpopw\t%ax")
            self._emit_binop16(op[:-1], lt.signed)
            self.emit("\tpopw\t%bx")
            self._store_to_bx(lt, lt)
            return lt

        # Not an assignment: rewind and parse ternary
        self.pos = save_pos
        del self.asm_text[save_len:]
        return self.gen_ternary()

    def gen_ternary(self):
        t = self.gen_logor()
        if self.match("OP", "?"):
            lf = self.new_lbl()
            le = self.new_lbl()
            self._test_ax_zero(t, lf)
            t1 = self.gen_expr()
            self.expect("OP", ":")
            self.emit(f"\tjmp\t{le}")
            self.emit(f"{lf}:")
            t2 = self.gen_ternary()
            self.emit(f"{le}:")
            return t1 if t1.size >= t2.size else t2
        return t

    def gen_logor(self):
        t = self.gen_logand()
        if self.peek() != ("OP", "||"):
            return t
        ltrue = self.new_lbl()
        lend = self.new_lbl()
        while True:
            if t.size == 4:
                self.emit("\torw\t%dx,%ax")
            else:
                self.emit("\ttestw\t%ax,%ax")
            self.emit(f"\tjne\t{ltrue}")
            if not self.match("OP", "||"):
                break
            t = self.gen_logand()
        self.emit("\txorw\t%ax,%ax")
        self.emit(f"\tjmp\t{lend}")
        self.emit(f"{ltrue}:")
        self.emit("\tmovw\t$1,%ax")
        self.emit(f"{lend}:")
        return T_INT

    def gen_logand(self):
        t = self.gen_bitor()
        if self.peek() != ("OP", "&&"):
            return t
        lfalse = self.new_lbl()
        lend = self.new_lbl()
        while True:
            self._test_ax_zero(t, lfalse)
            if not self.match("OP", "&&"):
                break
            t = self.gen_bitor()
        self.emit("\tmovw\t$1,%ax")
        self.emit(f"\tjmp\t{lend}")
        self.emit(f"{lfalse}:")
        self.emit("\txorw\t%ax,%ax")
        self.emit(f"{lend}:")
        return T_INT

    def _emit_binop16(self, op, signed):
        # LHS in %ax, RHS in %cx -> result in %ax
        if op == "+": self.emit("\taddw\t%cx,%ax")
        elif op == "-": self.emit("\tsubw\t%cx,%ax")
        elif op == "&": self.emit("\tandw\t%cx,%ax")
        elif op == "|": self.emit("\torw\t%cx,%ax")
        elif op == "^": self.emit("\txorw\t%cx,%ax")
        elif op == "<<": self.emit("\tshlw\t%cl,%ax")
        elif op == ">>":
            self.emit("\tsarw\t%cl,%ax" if signed else "\tshrw\t%cl,%ax")
        elif op == "*":
            self.emit("\timulw\t%cx" if signed else "\tmulw\t%cx")
        elif op in ("/", "%"):
            if signed:
                self.emit("\tcwd")
                self.emit("\tidivw\t%cx")
            else:
                self.emit("\txorw\t%dx,%dx")
                self.emit("\tdivw\t%cx")
            if op == "%":
                self.emit("\tmovw\t%dx,%ax")

    def _emit_binop32(self, op):
        # LHS in %dx:%ax, RHS in %si:%cx -> result in %dx:%ax
        if op == "+":
            self.emit("\taddw\t%cx,%ax")
            self.emit("\tadcw\t%si,%dx")
        elif op == "-":
            self.emit("\tsubw\t%cx,%ax")
            self.emit("\tsbbw\t%si,%dx")
        elif op == "&":
            self.emit("\tandw\t%cx,%ax")
            self.emit("\tandw\t%si,%dx")
        elif op == "|":
            self.emit("\torw\t%cx,%ax")
            self.emit("\torw\t%si,%dx")
        elif op == "^":
            self.emit("\txorw\t%cx,%ax")
            self.emit("\txorw\t%si,%dx")
        elif op == "<<":
            lloop = self.new_lbl()
            ldone = self.new_lbl()
            self.emit("\tandw\t$31,%cx")
            self.emit(f"{lloop}:")
            self.emit("\ttestw\t%cx,%cx")
            self.emit(f"\tje\t{ldone}")
            self.emit("\tshlw\t$1,%ax")
            self.emit("\trclw\t$1,%dx")
            self.emit("\tdecw\t%cx")
            self.emit(f"\tjmp\t{lloop}")
            self.emit(f"{ldone}:")
        elif op == ">>":
            lloop = self.new_lbl()
            ldone = self.new_lbl()
            self.emit("\tandw\t$31,%cx")
            self.emit(f"{lloop}:")
            self.emit("\ttestw\t%cx,%cx")
            self.emit(f"\tje\t{ldone}")
            self.emit("\tshrw\t$1,%dx")
            self.emit("\trcrw\t$1,%ax")
            self.emit("\tdecw\t%cx")
            self.emit(f"\tjmp\t{lloop}")
            self.emit(f"{ldone}:")
        elif op == "*":
            self.emit("\tmulw\t%cx")
        elif op in ("/", "%"):
            self.emit("\tdivw\t%cx")
            if op == "%":
                self.emit("\tmovw\t%dx,%ax")
            self.emit("\txorw\t%dx,%dx")

    def _gen_binary_level(self, next_fn, ops):
        t = next_fn()
        while self.peek()[0] == "OP" and self.peek()[1] in ops:
            op = self.expect("OP")
            if t.size == 4:
                self.emit("\tpushw\t%dx")
                self.emit("\tpushw\t%ax")
                rt = next_fn()
                self._widen_to_32(rt)
                self.emit("\tmovw\t%ax,%cx")
                self.emit("\tmovw\t%dx,%si")
                self.emit("\tpopw\t%ax")
                self.emit("\tpopw\t%dx")
                self._emit_binop32(op)
                t = T_ULONG
            else:
                self.emit("\tpushw\t%ax")
                rt = next_fn()
                if rt.size == 4:
                    self.emit("\tmovw\t%ax,%cx")
                    self.emit("\tmovw\t%dx,%si")
                    self.emit("\tpopw\t%ax")
                    self._widen_to_32(t)
                    self._emit_binop32(op)
                    t = T_ULONG
                else:
                    if t.kind == "ptr" and op in ("+", "-") and t.elem_size() > 1:
                        self.emit(f"\tmovw\t${t.elem_size()},%cx")
                        self.emit("\timulw\t%cx")
                    self.emit("\tmovw\t%ax,%cx")
                    self.emit("\tpopw\t%ax")
                    self._emit_binop16(op, t.signed and rt.signed)
                    if not (t.kind == "ptr"):
                        t = T_UINT if (not t.signed or not rt.signed) else T_INT
        return t

    def gen_bitor(self):   return self._gen_binary_level(self.gen_bitxor, ("|",))
    def gen_bitxor(self):  return self._gen_binary_level(self.gen_bitand, ("^",))
    def gen_bitand(self):  return self._gen_binary_level(self.gen_eq, ("&",))
    def gen_shift(self):   return self._gen_binary_level(self.gen_add, ("<<", ">>"))
    def gen_add(self):     return self._gen_binary_level(self.gen_mul, ("+", "-"))
    def gen_mul(self):     return self._gen_binary_level(self.gen_unary, ("*", "/", "%"))

    def gen_eq(self):
        t = self.gen_rel()
        while self.peek()[0] == "OP" and self.peek()[1] in ("==", "!="):
            op = self.expect("OP")
            t = self._gen_cmp(t, self.gen_rel, op)
        return t

    def gen_rel(self):
        t = self.gen_shift()
        while self.peek()[0] == "OP" and self.peek()[1] in ("<", "<=", ">", ">="):
            op = self.expect("OP")
            t = self._gen_cmp(t, self.gen_shift, op)
        return t

    def _gen_cmp(self, lt, rhs_fn, op):
        ltrue = self.new_lbl()
        lend = self.new_lbl()
        if lt.size == 4:
            self.emit("\tpushw\t%dx")
            self.emit("\tpushw\t%ax")
            rt = rhs_fn()
            self._widen_to_32(rt)
            self.emit("\tmovw\t%ax,%cx")
            self.emit("\tmovw\t%dx,%si")
            self.emit("\tpopw\t%ax")
            self.emit("\tpopw\t%dx")
            self.emit("\tsubw\t%cx,%ax")
            self.emit("\tsbbw\t%si,%dx")
            if op == "==":
                self.emit("\torw\t%dx,%ax")
                self.emit(f"\tje\t{ltrue}")
            elif op == "!=":
                self.emit("\torw\t%dx,%ax")
                self.emit(f"\tjne\t{ltrue}")
            elif op == "<":
                self.emit(f"\tjb\t{ltrue}")
            elif op == ">=":
                self.emit(f"\tjae\t{ltrue}")
            elif op == "<=":
                self.emit(f"\tjb\t{ltrue}")
                self.emit("\torw\t%dx,%ax")
                self.emit(f"\tje\t{ltrue}")
            elif op == ">":
                lskip = self.new_lbl()
                self.emit(f"\tjb\t{lskip}")
                self.emit("\torw\t%dx,%ax")
                self.emit(f"\tjne\t{ltrue}")
                self.emit(f"{lskip}:")
        else:
            self.emit("\tpushw\t%ax")
            rt = rhs_fn()
            self.emit("\tmovw\t%ax,%cx")
            self.emit("\tpopw\t%ax")
            self.emit("\tcmpw\t%cx,%ax")
            signed = lt.signed and rt.signed
            jmap = {
                "==": "je", "!=": "jne",
                "<": "jl" if signed else "jb",
                "<=": "jle" if signed else "jbe",
                ">": "jg" if signed else "ja",
                ">=": "jge" if signed else "jae",
            }
            self.emit(f"\t{jmap[op]}\t{ltrue}")
        self.emit("\txorw\t%ax,%ax")
        self.emit(f"\tjmp\t{lend}")
        self.emit(f"{ltrue}:")
        self.emit("\tmovw\t$1,%ax")
        self.emit(f"{lend}:")
        return T_INT

    def gen_unary(self):
        # Cast expression: (type) expr
        if self.peek() == ("OP", "(") and self.is_type_start(1):
            self.expect("OP", "(")
            _, bt = self.parse_base_type()
            _, ct = self.parse_declarator(bt)
            self.expect("OP", ")")
            rt = self.gen_unary()
            if ct.size == 4:
                self._widen_to_32(rt)
            elif ct.size == 1:
                if ct.signed:
                    self.emit("\tcbw")
                else:
                    self.emit("\txorb\t%ah,%ah")
            return ct

        if self.match("KW", "sizeof"):
            if self.peek() == ("OP", "(") and self.is_type_start(1):
                self.expect("OP", "(")
                _, bt = self.parse_base_type()
                _, ct = self.parse_declarator(bt)
                self.expect("OP", ")")
                self.emit(f"\tmovw\t${ct.size},%ax")
                return T_UINT
            if self.match("OP", "("):
                save_len = len(self.asm_text)
                et = self.gen_expr()
                del self.asm_text[save_len:]
                self.expect("OP", ")")
                self.emit(f"\tmovw\t${et.size},%ax")
                return T_UINT
            save_len = len(self.asm_text)
            et = self.gen_unary()
            del self.asm_text[save_len:]
            self.emit(f"\tmovw\t${et.size},%ax")
            return T_UINT

        if self.match("OP", "-"):
            t = self.gen_unary()
            if t.size == 4:
                self.emit("\tnotw\t%ax")
                self.emit("\tnotw\t%dx")
                self.emit("\taddw\t$1,%ax")
                self.emit("\tadcw\t$0,%dx")
            else:
                self.emit("\tnegw\t%ax")
            return t
        if self.match("OP", "+"):
            return self.gen_unary()
        if self.match("OP", "~"):
            t = self.gen_unary()
            self.emit("\tnotw\t%ax")
            if t.size == 4:
                self.emit("\tnotw\t%dx")
            return t
        if self.match("OP", "!"):
            t = self.gen_unary()
            ltrue = self.new_lbl()
            lend = self.new_lbl()
            self._test_ax_zero(t, ltrue)
            self.emit("\txorw\t%ax,%ax")
            self.emit(f"\tjmp\t{lend}")
            self.emit(f"{ltrue}:")
            self.emit("\tmovw\t$1,%ax")
            self.emit(f"{lend}:")
            return T_INT
        if self.match("OP", "&"):
            t = self._gen_lvalue()
            return CType("ptr", 2, False, base=t)
        if self.match("OP", "*"):
            t = self.gen_unary()
            self.emit("\tmovw\t%ax,%bx")
            res_t = t.base if t.base else T_INT
            return self._load_from_bx(res_t)
        if self.peek()[0] == "OP" and self.peek()[1] in ("++", "--"):
            op = self.expect("OP")
            t = self._gen_lvalue()
            step = t.elem_size() if t.kind == "ptr" else 1
            self.emit("\tmovw\t%ax,%bx")
            self._load_from_bx(t)
            self.emit(f"\t{'addw' if op == '++' else 'subw'}\t${step},%ax")
            self._store_to_bx(t, t)
            return t
        return self.gen_postfix()

    def gen_postfix(self):
        # Handle direct function call or primary
        t = self.gen_primary()
        while True:
            if self.match("OP", "("):
                # Call: if previous emitted $func_addr, optimize; otherwise indirect call
                fn_name = None
                if self.asm_text and self.asm_text[-1].startswith("\tmovw\t$") and self.asm_text[-1].endswith(",%ax"):
                    cand = self.asm_text[-1][7:-4]
                    if cand in self.globals and self.globals[cand].kind == "func":
                        fn_name = cand
                        self.asm_text.pop()
                    elif cand not in self.locals and not cand[0].isdigit():
                        fn_name = cand
                        self.asm_text.pop()
                if fn_name is None:
                    self.emit("\tpushw\t%ax")
                # Parse arguments, evaluate right-to-left (collect AST-less via temp buffer)
                arg_asms = []
                arg_bytes = 0
                if not self.match("OP", ")"):
                    while True:
                        start_idx = len(self.asm_text)
                        at = self.gen_assign()
                        chunk = self.asm_text[start_idx:]
                        del self.asm_text[start_idx:]
                        if at.size == 4:
                            chunk.append("\tpushw\t%dx")
                            chunk.append("\tpushw\t%ax")
                            arg_bytes += 4
                        else:
                            chunk.append("\tpushw\t%ax")
                            arg_bytes += 2
                        arg_asms.append(chunk)
                        if not self.match("OP", ","):
                            break
                    self.expect("OP", ")")
                for chunk in reversed(arg_asms):
                    self.asm_text.extend(chunk)
                if fn_name is not None:
                    self.emit(f"\tcall\t{fn_name}")
                    if arg_bytes:
                        self.emit(f"\taddw\t${arg_bytes},%sp")
                else:
                    self.emit(f"\tmovw\t{arg_bytes}(%sp),%bx")
                    self.emit("\tcall\t*%bx")
                    self.emit(f"\taddw\t${arg_bytes + 2},%sp")
                if t.kind == "func" and t.base:
                    t = t.base
                elif t.kind == "ptr" and t.base:
                    t = t.base
                else:
                    t = T_INT
            elif self.match("OP", "["):
                self.emit("\tpushw\t%ax")
                self.gen_expr()
                self.expect("OP", "]")
                elem_t = t.base if t.base else T_INT
                esz = max(1, elem_t.size)
                if esz == 2:
                    self.emit("\tshlw\t$1,%ax")
                elif esz == 4:
                    self.emit("\tshlw\t$2,%ax")
                elif esz != 1:
                    self.emit(f"\tmovw\t${esz},%cx")
                    self.emit("\timulw\t%cx")
                self.emit("\tpopw\t%bx")
                self.emit("\taddw\t%ax,%bx")
                t = self._load_from_bx(elem_t)
            elif self.match("OP", "."):
                fld = self.expect("ID")
                foff, ft = self._lookup_field(t, fld)
                self.emit("\tmovw\t%ax,%bx")
                if foff:
                    self.emit(f"\taddw\t${foff},%bx")
                t = self._load_from_bx(ft)
            elif self.match("OP", "->"):
                fld = self.expect("ID")
                st = t.base if t.base else t
                foff, ft = self._lookup_field(st, fld)
                self.emit("\tmovw\t%ax,%bx")
                if foff:
                    self.emit(f"\taddw\t${foff},%bx")
                t = self._load_from_bx(ft)
            elif self.peek()[0] == "OP" and self.peek()[1] in ("++", "--"):
                # Postfix ++/--: already loaded value, need address -> simpler: re-evaluate via save
                op = self.expect("OP")
                # Fallback increment in-place if last instruction was load from (%bp) or global
                step = t.elem_size() if t.kind == "ptr" else 1
                if self.asm_text and self.asm_text[-1].startswith("\tmovw\t") and self.asm_text[-1].endswith(",%ax"):
                    src_mem = self.asm_text[-1][6:-4]
                    self.emit(f"\t{'addw' if op == '++' else 'subw'}\t${step},{src_mem}")
                elif self.asm_text and self.asm_text[-1].startswith("\tmovb\t(%bx),%al"):
                    self.emit(f"\t{'addb' if op == '++' else 'subb'}\t${step},(%bx)")
            else:
                break
        return t

    def gen_primary(self):
        tk, tv = self.peek()
        if tk == "NUM":
            self.pos += 1
            val, is_long = tv
            if is_long or val > 0xFFFF or val < -32768:
                self.emit(f"\tmovw\t${val & 0xFFFF},%ax")
                self.emit(f"\tmovw\t${(val >> 16) & 0xFFFF},%dx")
                return T_ULONG
            self.emit(f"\tmovw\t${val & 0xFFFF},%ax")
            return T_INT
        if tk == "STR":
            self.pos += 1
            lbl = self._intern_string(tv)
            self.emit(f"\tmovw\t${lbl},%ax")
            return CType("ptr", 2, False, base=T_CHAR)
        if self.match("OP", "("):
            t = self.gen_expr()
            self.expect("OP", ")")
            return t
        if tk == "ID":
            name = self.expect("ID")
            if name in self.locals:
                loc, t = self.locals[name]
                if t.kind == "array" or t.kind == "struct":
                    if isinstance(loc, str):
                        self.emit(f"\tmovw\t${loc},%ax")
                    else:
                        self.emit(f"\tleaw\t{loc}(%bp),%ax")
                    return t.decay()
                if isinstance(loc, str):
                    if t.size == 1:
                        self.emit(f"\tmovb\t{loc},%al")
                        self.emit("\tcbw" if t.signed else "\txorb\t%ah,%ah")
                    elif t.size == 4:
                        self.emit(f"\tmovw\t{loc},%ax")
                        self.emit(f"\tmovw\t{loc}+2,%dx")
                    else:
                        self.emit(f"\tmovw\t{loc},%ax")
                else:
                    if t.size == 1:
                        self.emit(f"\tmovb\t{loc}(%bp),%al")
                        self.emit("\tcbw" if t.signed else "\txorb\t%ah,%ah")
                    elif t.size == 4:
                        self.emit(f"\tmovw\t{loc}(%bp),%ax")
                        self.emit(f"\tmovw\t{loc+2}(%bp),%dx")
                    else:
                        self.emit(f"\tmovw\t{loc}(%bp),%ax")
                return t
            if name in self.globals:
                t = self.globals[name]
                if t.kind in ("array", "func", "struct"):
                    self.emit(f"\tmovw\t${name},%ax")
                    return t.decay()
                if t.size == 1:
                    self.emit(f"\tmovb\t{name},%al")
                    self.emit("\tcbw" if t.signed else "\txorb\t%ah,%ah")
                elif t.size == 4:
                    self.emit(f"\tmovw\t{name},%ax")
                    self.emit(f"\tmovw\t{name}+2,%dx")
                else:
                    self.emit(f"\tmovw\t{name},%ax")
                return t
            # Implicitly declared external function
            self.emit(f"\tmovw\t${name},%ax")
            return CType("func", 2, False, base=T_INT)
        raise SyntaxError(f"Unexpected token in primary: {(tk, tv)}")


INV_JCC = {
    "je": "jne", "jne": "je",
    "jl": "jge", "jge": "jl",
    "jle": "jg", "jg": "jle",
    "jb": "jae", "jae": "jb",
    "jbe": "ja", "ja": "jbe",
}


def peephole_optimize(lines):
    """AT&T b16cc-style 80186 peephole optimizer over emitted assembly lines."""
    cur = [ln for ln in lines if ln != "\t/ no locals"]
    for _pass in range(4):
        # Count label references so we never delete a multi-referenced label
        lbl_refs = {}
        for ln in cur:
            parts = ln.split()
            if len(parts) == 2 and parts[1].startswith(".L"):
                lbl_refs[parts[1]] = lbl_refs.get(parts[1], 0) + 1
        out = []
        i = 0
        n = len(cur)
        changed = False
        while i < n:
            # 1. Direct compare-and-branch (eliminates 0/1 materialization)
            if (
                i + 7 < n
                and cur[i].startswith("\t")
                and cur[i].split()[0] in INV_JCC
                and lbl_refs.get(cur[i].split()[1], 0) == 1
                and cur[i + 1] == "\txorw\t%ax,%ax"
                and cur[i + 2].startswith("\tjmp\t")
                and lbl_refs.get(cur[i + 2].split()[1], 0) == 1
                and cur[i + 3] == cur[i].split()[1] + ":"
                and cur[i + 4] == "\tmovw\t$1,%ax"
                and cur[i + 5] == cur[i + 2].split()[1] + ":"
                and cur[i + 6] == "\ttestw\t%ax,%ax"
                and cur[i + 7].split()[0] in ("je", "jne")
            ):
                jcc = cur[i].split()[0]
                br_op, br_tgt = cur[i + 7].split()
                new_jcc = INV_JCC[jcc] if br_op == "je" else jcc
                out.append(f"\t{new_jcc}\t{br_tgt}")
                i += 8
                changed = True
                continue

            # 2. Fold pushw %ax; movw SRC,%ax; movw %ax,%cx; popw %ax; <alu> %cx,%ax
            if (
                i + 4 < n
                and cur[i] == "\tpushw\t%ax"
                and cur[i + 1].startswith("\tmovw\t") and cur[i + 1].endswith(",%ax")
                and cur[i + 2] == "\tmovw\t%ax,%cx"
                and cur[i + 3] == "\tpopw\t%ax"
            ):
                src = cur[i + 1][6:-4]
                alu_line = cur[i + 4]
                parts = alu_line.split()
                if len(parts) == 2 and parts[1] == "%cx,%ax" and parts[0] in (
                    "addw", "subw", "andw", "orw", "xorw", "cmpw"
                ):
                    out.append(f"\t{parts[0]}\t{src},%ax")
                    i += 5
                    changed = True
                    continue
                if len(parts) == 2 and parts[1] == "%cl,%ax" and parts[0] in ("shlw", "shrw", "sarw") and src.startswith("$"):
                    out.append(f"\t{parts[0]}\t{src},%ax")
                    i += 5
                    changed = True
                    continue

            # 3. Fold leaw disp(%bp),%ax; pushw %ax; movw VAL,%ax; popw %bx; movw %ax,(%bx)
            if (
                i + 4 < n
                and cur[i].startswith("\tleaw\t") and cur[i].endswith(",%ax")
                and cur[i + 1] == "\tpushw\t%ax"
                and cur[i + 2].startswith("\tmovw\t") and cur[i + 2].endswith(",%ax")
                and cur[i + 3] == "\tpopw\t%bx"
                and cur[i + 4] == "\tmovw\t%ax,(%bx)"
            ):
                dst_mem = cur[i][6:-4]
                out.append(cur[i + 2])
                out.append(f"\tmovw\t%ax,{dst_mem}")
                i += 5
                changed = True
                continue

            # 4. Fold movw $sym,%ax; pushw %ax; movw VAL,%ax; popw %bx; movw %ax,(%bx)
            if (
                i + 4 < n
                and cur[i].startswith("\tmovw\t$") and cur[i].endswith(",%ax")
                and not cur[i][7].isdigit()
                and cur[i + 1] == "\tpushw\t%ax"
                and cur[i + 2].startswith("\tmovw\t") and cur[i + 2].endswith(",%ax")
                and cur[i + 3] == "\tpopw\t%bx"
                and cur[i + 4] == "\tmovw\t%ax,(%bx)"
            ):
                dst_sym = cur[i][7:-4]
                out.append(cur[i + 2])
                out.append(f"\tmovw\t%ax,{dst_sym}")
                i += 5
                changed = True
                continue

            # 5. Fold movw $0,%ax -> xorw %ax,%ax
            if cur[i] == "\tmovw\t$0,%ax":
                out.append("\txorw\t%ax,%ax")
                i += 1
                changed = True
                continue

            # 6. Fold addw $1,%ax -> incw %ax / subw $1,%ax -> decw %ax
            if cur[i] == "\taddw\t$1,%ax":
                out.append("\tincw\t%ax")
                i += 1
                changed = True
                continue
            if cur[i] == "\tsubw\t$1,%ax":
                out.append("\tdecw\t%ax")
                i += 1
                changed = True
                continue

            # 7. Fold jmp .Lret right before .Lret:
            if (
                i + 1 < n
                and cur[i].startswith("\tjmp\t")
                and cur[i + 1] == cur[i].split()[1] + ":"
            ):
                i += 1
                changed = True
                continue

            out.append(cur[i])
            i += 1
        cur = out
        if not changed:
            break
    return cur


def compile_c_to_asm(in_path, out_path, include_dirs=None, defines=None):
    pp = Preprocessor(include_dirs=include_dirs, defines=defines)
    pre = pp.preprocess(in_path)
    comp = Compiler()
    asm = comp.compile(pre)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(asm)


def main():
    ap = argparse.ArgumentParser(description="AT&T SVR3 SGS 80186 C Compiler (i186cc)")
    ap.add_argument("inputs", nargs="+", help="Input .c / .s / .o / .ifile files")
    ap.add_argument("-S", action="store_true", help="Compile to assembly (.s) only")
    ap.add_argument("-c", action="store_true", help="Compile/assemble to COFF object (.o) only")
    ap.add_argument("-I", dest="inc", action="append", default=[], help="Include directory")
    ap.add_argument("-D", dest="defs", action="append", default=[], help="Macro definition")
    ap.add_argument("-O", action="store_true", help="Enable optimization (accepted for compatibility)")
    ap.add_argument("-o", "--output", help="Output file")
    args = ap.parse_args()

    from i186as import assemble_file
    from i186ld import link_files

    objs = []
    ifiles = []
    for inp in args.inputs:
        if inp.endswith(".ifile"):
            ifiles.append(inp)
        elif inp.endswith(".c"):
            base = os.path.splitext(inp)[0]
            s_path = args.output if (args.S and args.output) else (base + ".s")
            compile_c_to_asm(inp, s_path, include_dirs=args.inc, defines=args.defs)
            if args.S:
                continue
            o_path = args.output if (args.c and args.output) else (base + ".o")
            assemble_file(s_path, o_path)
            if not args.c:
                os.remove(s_path)
            objs.append(o_path)
        elif inp.endswith(".s"):
            base = os.path.splitext(inp)[0]
            o_path = args.output if (args.c and args.output) else (base + ".o")
            assemble_file(inp, o_path)
            objs.append(o_path)
        else:
            objs.append(inp)

    if not args.S and not args.c and objs:
        out = args.output or "a.out"
        if not ifiles:
            sys.exit("i186cc: linking requires a .ifile script")
        link_files(ifiles[0], objs, out)


if __name__ == "__main__":
    main()
