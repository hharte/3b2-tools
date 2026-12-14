#!/usr/bin/env python3
"""Shared AT&T B16MAGIC / X86MAGIC 80186 COFF definitions and binary I/O.

AT&T SVR3 3B2 CIO pump binaries (/lib/pump/*) use big-endian COFF headers
(F_AR32W = 0x0200, matching the WE 32100 host) wrapping little-endian 16-bit
Intel 80186 machine code and data.
"""

import struct

# COFF magic numbers (usr/src/cmd/sgs/inc/common/filehdr.h)
B16MAGIC = 0x0142
X86MAGIC = 0x0148

# File header flags
F_RELFLG = 0x0001
F_EXEC   = 0x0002
F_LNNO   = 0x0004
F_LSYMS  = 0x0008
F_AR32W  = 0x0200

# Section header flags
STYP_REG  = 0x0000
STYP_TEXT = 0x0020
STYP_DATA = 0x0040
STYP_BSS  = 0x0080

# 80186 relocation types (usr/src/cmd/sgs/inc/common/reloc.h)
R_ABS     = 0o00
R_DIR16   = 0o01
R_REL16   = 0o02
R_IND16   = 0o03
R_OFF8    = 0o07
R_OFF16   = 0o10
R_SEG12   = 0o11
R_AUX     = 0o13
R_OPT16   = 0o14
R_PCRBYTE = 0o22
R_PCRWORD = 0o23

# Symbol storage classes
C_EXT  = 2
C_STAT = 3

# Struct formats (AT&T big-endian COFF headers: 20B filehdr, 40B scnhdr, 10B reloc, 18B syment)
FMT_FILHDR = ">HHIIIHH"    # magic, nscns, timdat, symptr, nsyms, opthdr, flags
FMT_SCNHDR = ">8sIIIIIIHHI" # name, paddr, vaddr, size, scnptr, relptr, lnnoptr, nreloc, nlnno, flags
FMT_RELOC  = ">IIH"        # vaddr, symndx, type
FMT_SYMENT = ">8sIHHBB"    # name, value, scnum, type, sclass, numaux

FILHDR_SZ = struct.calcsize(FMT_FILHDR)  # 20
SCNHDR_SZ = struct.calcsize(FMT_SCNHDR)  # 40
RELOC_SZ  = struct.calcsize(FMT_RELOC)   # 10
SYMENT_SZ = struct.calcsize(FMT_SYMENT)  # 18


class CoffSection:
    def __init__(self, name, flags=STYP_TEXT, paddr=0, vaddr=0, data=b"", size=None):
        self.name = name
        self.flags = flags
        self.paddr = paddr
        self.vaddr = vaddr
        self.data = bytearray(data)
        self._explicit_size = size
        self.relocs = []  # list of (vaddr, symndx, rtype)

    @property
    def size(self):
        if self._explicit_size is not None:
            return self._explicit_size
        return len(self.data)


class CoffSymbol:
    def __init__(self, name, value=0, scnum=0, symtype=0, sclass=C_EXT):
        self.name = name
        self.value = value
        self.scnum = scnum  # 1-based section index, 0 = undef, -1 = abs
        self.symtype = symtype
        self.sclass = sclass


class CoffFile:
    def __init__(self, magic=B16MAGIC, flags=F_AR32W, timdat=0):
        self.magic = magic
        self.flags = flags
        self.timdat = timdat
        self.sections = []
        self.symbols = []

    def to_bytes(self):
        nscns = len(self.sections)
        off = FILHDR_SZ + nscns * SCNHDR_SZ

        # Assign raw data pointers
        scn_ptrs = []
        for s in self.sections:
            if (s.flags & STYP_BSS) or len(s.data) == 0:
                scn_ptrs.append(0)
            else:
                scn_ptrs.append(off)
                off += len(s.data)

        # Assign relocation pointers
        rel_ptrs = []
        for s in self.sections:
            if s.relocs:
                rel_ptrs.append(off)
                off += len(s.relocs) * RELOC_SZ
            else:
                rel_ptrs.append(0)

        # Symbol table + string table
        strtab = bytearray(4)  # 4-byte length prefix
        sym_bytes = bytearray()
        if self.symbols:
            symptr = off
            for sym in self.symbols:
                bname = sym.name.encode("ascii")
                if len(bname) <= 8:
                    raw_name = bname.ljust(8, b"\x00")
                else:
                    stroff = len(strtab)
                    strtab.extend(bname + b"\x00")
                    raw_name = struct.pack(">II", 0, stroff)
                scnum_u16 = sym.scnum & 0xFFFF
                sym_bytes.extend(struct.pack(
                    FMT_SYMENT, raw_name, sym.value & 0xFFFFFFFF,
                    scnum_u16, sym.symtype, sym.sclass, 0
                ))
            struct.pack_into(">I", strtab, 0, len(strtab))
        else:
            symptr = 0

        out = bytearray()
        out.extend(struct.pack(
            FMT_FILHDR, self.magic, nscns, self.timdat,
            symptr, len(self.symbols), 0, self.flags
        ))

        for idx, s in enumerate(self.sections):
            bname = s.name.encode("ascii")[:8].ljust(8, b"\x00")
            out.extend(struct.pack(
                FMT_SCNHDR, bname, s.paddr & 0xFFFFFFFF, s.vaddr & 0xFFFFFFFF,
                s.size & 0xFFFFFFFF, scn_ptrs[idx], rel_ptrs[idx], 0,
                len(s.relocs), 0, s.flags
            ))

        for idx, s in enumerate(self.sections):
            if scn_ptrs[idx]:
                out.extend(s.data)

        for idx, s in enumerate(self.sections):
            for (rvaddr, rsym, rtype) in s.relocs:
                out.extend(struct.pack(FMT_RELOC, rvaddr & 0xFFFFFFFF, rsym, rtype))

        if self.symbols:
            out.extend(sym_bytes)
            out.extend(strtab)

        return bytes(out)

    @classmethod
    def from_bytes(cls, data):
        magic, nscns, timdat, symptr, nsyms, opthdr, flags = struct.unpack_from(FMT_FILHDR, data, 0)
        cf = cls(magic=magic, flags=flags, timdat=timdat)
        pos = FILHDR_SZ + opthdr
        scn_meta = []
        for _ in range(nscns):
            name_b, paddr, vaddr, size, scnptr, relptr, lnnoptr, nreloc, nlnno, sflags = struct.unpack_from(FMT_SCNHDR, data, pos)
            pos += SCNHDR_SZ
            name = name_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            raw = data[scnptr:scnptr + size] if (scnptr and not (sflags & STYP_BSS)) else b""
            s = CoffSection(name=name, flags=sflags, paddr=paddr, vaddr=vaddr, data=raw, size=size)
            if relptr and nreloc:
                rpos = relptr
                for _ in range(nreloc):
                    rvaddr, rsym, rtype = struct.unpack_from(FMT_RELOC, data, rpos)
                    rpos += RELOC_SZ
                    s.relocs.append((rvaddr, rsym, rtype))
            cf.sections.append(s)

        if symptr and nsyms:
            strtab_off = symptr + nsyms * SYMENT_SZ
            spos = symptr
            i = 0
            while i < nsyms:
                name_b, val, scnum, stype, sclass, numaux = struct.unpack_from(FMT_SYMENT, data, spos)
                spos += SYMENT_SZ
                if scnum >= 0x8000:
                    scnum -= 0x10000
                zero, stroff = struct.unpack(">II", name_b)
                if zero == 0 and stroff >= 4 and strtab_off + stroff < len(data):
                    end = data.find(b"\x00", strtab_off + stroff)
                    name = data[strtab_off + stroff:end].decode("ascii", errors="replace")
                else:
                    name = name_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                cf.symbols.append(CoffSymbol(name, val, scnum, stype, sclass))
                i += 1
                for _ in range(numaux):
                    cf.symbols.append(CoffSymbol("", 0, 0, 0, 0))
                    spos += SYMENT_SZ
                    i += 1
        return cf
