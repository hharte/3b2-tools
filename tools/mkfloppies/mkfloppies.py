#!/usr/bin/env python3
"""
mkfloppies.py - AT&T 3B2/400 SVR3.2 Essential Utilities (EU1..EU6) floppy
mastering tool.

Builds authentic 737,280-byte (80 cylinders x 2 heads x 9 sectors x 512 bytes)
512-byte-block System V (S5FS) floppy diskette images from a staged SVR3.2
root filesystem tree and the EU1..EU6 JSON manifest (svr32_floppies.json).

Floppy layout:
  - EU1 (bootable):
      Cylinder 0 (sectors 0..17, 0x0000..0x23ff):
        sec 0        : /lib/mboot raw .text/.data image (512 bytes)
        sec 1        : 8-byte boot header (big-endian load_addr, byte_len)
                       followed by 0xe5 pad
        sec 2..13    : /lib/olboot raw .text/.data image (up to 6144 bytes)
        sec 14..17   : 0xe5 filler
      Cylinders 1..79 (sectors 18..1439, 0x2400..0xb3fff):
        512-byte S5FS (1422 blocks)
  - EU2..EU6 (data/install floppies):
      Cylinders 0..79 (sectors 0..1439, 0x0000..0xb3fff):
        512-byte S5FS (1440 blocks)

Usage:
  python mkfloppies.py --root <staged_root> --manifest svr32_floppies.json \
      --outdir <out_dir> [--mboot <path>] [--olboot <path>] [--only EU1,EU2]
"""

import argparse
import json
import os
import struct
import time

FLOPPY_SIZE = 737280        # 80 * 18 * 512
SEC_SIZE = 512
BSIZE = 512
S5_MAGIC = 0xfd187e20
S5_TYPE_512 = 1
INODES_PER_BLK = 8          # 512 / 64
NICINOD = 100
NICFREE = 50


def extract_coff_flat(path):
    """Extract contiguous .text + .data bytes and base vaddr from a WE 32100 COFF."""
    d = open(path, "rb").read()
    magic, nscns, timdat, symptr, nsyms, opthdr, flags = struct.unpack(">HHIIIHH", d[:20])
    if magic not in (0x0170, 0x0171):
        # Raw flat binary already
        return 0x0207a800, d
    off = 20 + opthdr
    secs = []
    for _ in range(nscns):
        name, paddr, vaddr, sz, scnptr, *_ = struct.unpack(">8sIIIIIIHHI", d[off:off + 40])
        off += 40
        sn = name.split(b"\x00")[0].decode("ascii", "replace")
        if sn in (".text", ".data") and scnptr and sz:
            secs.append((vaddr, d[scnptr:scnptr + sz]))
    secs.sort(key=lambda x: x[0])
    base = secs[0][0]
    end = max(va + len(b) for va, b in secs)
    out = bytearray(end - base)
    for va, b in secs:
        out[va - base:va - base + len(b)] = b
    return base, bytes(out)


class S5Builder:
    """Builds a 512-byte or 1024-byte-block AT&T System V filesystem image in memory."""

    def __init__(self, nblocks, isize, fname="", fpack="", dinfo=(1, 18, 0, 0), stime=None, bsize=512):
        self.bsize = bsize
        self.s_type = {512: 1, 1024: 2}[bsize]
        self.inodes_per_blk = bsize // 64
        self.nblocks = nblocks
        self.isize = isize              # total blocks for boot+sb+inodes (first data blk = isize)
        self.fname = fname.encode("ascii")[:6]
        self.fpack = fpack.encode("ascii")[:6]
        self.dinfo = dinfo
        self.max_inodes = (isize - 2) * self.inodes_per_blk
        self.img = bytearray(nblocks * bsize)
        self.next_ino = 2               # inode 1 reserved; inode 2 = root dir
        self.next_blk = isize
        self.inodes = {}                # ino -> dict
        self.dir_entries = {}           # dir_ino -> list of (ino, name)
        self.path_to_ino = {}
        self.now = int(stime) if stime is not None else int(time.time())

        # Create root directory (inode 2)
        self.inodes[2] = {
            "mode": 0o040755, "nlink": 2, "uid": 0, "gid": 0,
            "size": 0, "addrs": [0] * 13,
        }
        self.dir_entries[2] = [(2, "."), (2, "..")]
        self.path_to_ino["/"] = 2
        self.next_ino = 3

    def _alloc_blk(self):
        if self.next_blk >= self.nblocks:
            raise RuntimeError(f"S5FS out of space ({self.nblocks} blocks)")
        b = self.next_blk
        self.next_blk += 1
        return b

    def _alloc_ino(self):
        if self.next_ino > self.max_inodes:
            raise RuntimeError(f"S5FS out of inodes (max {self.max_inodes})")
        ino = self.next_ino
        self.next_ino += 1
        return ino

    def _write_blk(self, blk, data):
        off = blk * self.bsize
        self.img[off:off + len(data)] = data

    def _write_data_blocks(self, data):
        """Allocate and write file data blocks, returning 13-element addr list."""
        addrs = [0] * 13
        nblks = (len(data) + self.bsize - 1) // self.bsize
        if nblks == 0:
            return addrs
        blks = []
        for i in range(nblks):
            b = self._alloc_blk()
            chunk = data[i * self.bsize:(i + 1) * self.bsize]
            self._write_blk(b, chunk)
            blks.append(b)
        for i in range(min(10, len(blks))):
            addrs[i] = blks[i]
        if len(blks) > 10:
            rem = blks[10:]
            nind = self.bsize // 4      # 128 (512B) or 256 (1024B) pointers per indirect block
            if len(rem) <= nind:
                ib = self._alloc_blk()
                buf = bytearray(self.bsize)
                for idx, b in enumerate(rem):
                    struct.pack_into(">I", buf, idx * 4, b)
                self._write_blk(ib, buf)
                addrs[10] = ib
            else:
                # Single indirect (first nind) + double indirect
                ib = self._alloc_blk()
                buf = bytearray(self.bsize)
                for idx, b in enumerate(rem[:nind]):
                    struct.pack_into(">I", buf, idx * 4, b)
                self._write_blk(ib, buf)
                addrs[10] = ib
                rem2 = rem[nind:]
                dib = self._alloc_blk()
                dbuf = bytearray(self.bsize)
                for j in range(0, len(rem2), nind):
                    sub = self._alloc_blk()
                    sbuf = bytearray(self.bsize)
                    for idx, b in enumerate(rem2[j:j + nind]):
                        struct.pack_into(">I", sbuf, idx * 4, b)
                    self._write_blk(sub, sbuf)
                    struct.pack_into(">I", dbuf, (j // nind) * 4, sub)
                self._write_blk(dib, dbuf)
                addrs[11] = dib
        return addrs

    def _ensure_parent(self, path):
        parent = os.path.dirname(path)
        if not parent:
            parent = "/"
        if parent not in self.path_to_ino:
            self.add_dir(parent, 0o755, 0, 0)
        return self.path_to_ino[parent]

    def add_dir(self, path, perm, uid, gid):
        if path in self.path_to_ino:
            return self.path_to_ino[path]
        pino = self._ensure_parent(path)
        ino = self._alloc_ino()
        self.inodes[ino] = {
            "mode": 0o040000 | perm, "nlink": 2, "uid": uid, "gid": gid,
            "size": 0, "addrs": [0] * 13,
        }
        self.dir_entries[ino] = [(ino, "."), (pino, "..")]
        self.dir_entries[pino].append((ino, os.path.basename(path)))
        self.inodes[pino]["nlink"] += 1
        self.path_to_ino[path] = ino
        return ino

    def add_file(self, path, perm, uid, gid, data):
        pino = self._ensure_parent(path)
        ino = self._alloc_ino()
        addrs = self._write_data_blocks(data)
        self.inodes[ino] = {
            "mode": 0o100000 | perm, "nlink": 1, "uid": uid, "gid": gid,
            "size": len(data), "addrs": addrs,
        }
        self.dir_entries[pino].append((ino, os.path.basename(path)))
        self.path_to_ino[path] = ino
        return ino

    def add_link(self, path, target):
        if target not in self.path_to_ino:
            raise RuntimeError(f"Hardlink target {target} not yet added for {path}")
        pino = self._ensure_parent(path)
        tino = self.path_to_ino[target]
        self.inodes[tino]["nlink"] += 1
        self.dir_entries[pino].append((tino, os.path.basename(path)))
        self.path_to_ino[path] = tino

    def add_dev(self, path, is_block, perm, uid, gid, major, minor):
        pino = self._ensure_parent(path)
        ino = self._alloc_ino()
        addrs = [0] * 13
        addrs[0] = ((major & 0xff) << 8) | (minor & 0xff)
        ftype = 0o060000 if is_block else 0o020000
        self.inodes[ino] = {
            "mode": ftype | perm, "nlink": 1, "uid": uid, "gid": gid,
            "size": 0, "addrs": addrs,
        }
        self.dir_entries[pino].append((ino, os.path.basename(path)))
        self.path_to_ino[path] = ino

    def finalize(self):
        # 1. Serialize all directory blocks
        for ino, ents in self.dir_entries.items():
            buf = bytearray(len(ents) * 16)
            for idx, (eino, nm) in enumerate(ents):
                struct.pack_into(">H", buf, idx * 16, eino)
                nb = nm.encode("ascii")[:14]
                buf[idx * 16 + 2:idx * 16 + 2 + len(nb)] = nb
            self.inodes[ino]["size"] = len(buf)
            self.inodes[ino]["addrs"] = self._write_data_blocks(bytes(buf))

        # 2. Write all inodes into blocks 2..(isize - 1)
        for ino, meta in self.inodes.items():
            off = 2 * self.bsize + (ino - 1) * 64
            struct.pack_into(
                ">HHHHI", self.img, off,
                meta["mode"], meta["nlink"], meta["uid"], meta["gid"], meta["size"]
            )
            for i, a in enumerate(meta["addrs"]):
                b3 = struct.pack(">I", a)[1:4]
                self.img[off + 12 + i * 3:off + 15 + i * 3] = b3
            struct.pack_into(">III", self.img, off + 52, self.now, self.now, self.now)

        # 3. Build free block chain (LIFO groups of NICFREE = 50)
        free_blks = list(range(self.next_blk, self.nblocks))
        tfree = len(free_blks)
        s_free = []
        if free_blks:
            chain = [0]
            for b in reversed(free_blks):
                if len(chain) == NICFREE:
                    # Flush chain into block b
                    fblk = bytearray(self.bsize)
                    struct.pack_into(">I", fblk, 0, len(chain))
                    for idx, fb in enumerate(chain):
                        struct.pack_into(">I", fblk, 4 + idx * 4, fb)
                    self._write_blk(b, fblk)
                    chain = [b]
                else:
                    chain.append(b)
            s_free = chain

        # 4. Write superblock at byte offset 512 (exact WE 32100 struct filsys layout)
        sb = bytearray(512)
        struct.pack_into(">H", sb, 0, self.isize)
        struct.pack_into(">I", sb, 4, self.nblocks)
        struct.pack_into(">h", sb, 8, len(s_free))
        for idx, fb in enumerate(s_free[:NICFREE]):
            struct.pack_into(">I", sb, 12 + idx * 4, fb)
        tinode = self.max_inodes - len(self.inodes) - 1
        free_inos = list(range(self.next_ino, min(self.next_ino + NICINOD, self.max_inodes + 1)))
        struct.pack_into(">h", sb, 212, len(free_inos))
        for idx, fi in enumerate(free_inos):
            struct.pack_into(">H", sb, 214 + idx * 2, fi)
        struct.pack_into(">I", sb, 420, self.now)
        struct.pack_into(">4h", sb, 424, *self.dinfo)
        struct.pack_into(">IH", sb, 432, tfree, max(0, tinode))
        sb[438:438 + len(self.fname)] = self.fname
        sb[444:444 + len(self.fpack)] = self.fpack
        struct.pack_into(">III", sb, 500, (0x7c269d38 - self.now) & 0xffffffff, S5_MAGIC, self.s_type)
        self.img[512:1024] = sb
        return bytes(self.img)


def build_floppy(name, spec, root_dir, mboot_path, olboot_path):
    fs_off = spec["fs_off"]
    bsize = spec.get("bsize", 512)
    inodes_per_blk = bsize // 64
    nblocks = spec.get("fsize") or ((FLOPPY_SIZE - fs_off) // bsize)
    non_links = sum(1 for e in spec["entries"] if e["type"] != "l")
    min_isize = 2 + (non_links + 1 + inodes_per_blk - 1) // inodes_per_blk
    isize = max(spec["isize"], min_isize)
    builder = S5Builder(
        nblocks, isize,
        spec.get("fname", ""), spec.get("fpack", ""),
        tuple(spec.get("dinfo", [1, 18, 0, 0])),
        spec.get("stime"),
        bsize=bsize,
    )
    missing = []

    for ent in spec["entries"]:
        t = ent["type"]
        p = ent["path"]
        if t == "d":
            builder.add_dir(p, int(ent["mode"], 8), ent["uid"], ent["gid"])
        elif t == "f":
            host_p = os.path.join(root_dir, p.lstrip("/").replace("/", os.sep))
            if not os.path.exists(host_p):
                missing.append(p)
                continue
            data = open(host_p, "rb").read()
            builder.add_file(p, int(ent["mode"], 8), ent["uid"], ent["gid"], data)
        elif t == "l":
            if ent["target"] in builder.path_to_ino:
                builder.add_link(p, ent["target"])
        elif t in ("b", "c"):
            builder.add_dev(p, t == "b", int(ent["mode"], 8), ent["uid"], ent["gid"], ent["major"], ent["minor"])

    fs_bytes = builder.finalize()
    floppy = bytearray(b"\xe5" * FLOPPY_SIZE)
    floppy[fs_off:fs_off + len(fs_bytes)] = fs_bytes

    if fs_off == 0x2400:
        # EU1 bootable cylinder 0: mboot at sec 0, olboot header at sec 1, olboot at sec 2..13
        if mboot_path:
            _, mb = extract_coff_flat(mboot_path)
            if len(mb) > SEC_SIZE:
                raise RuntimeError(f"mboot image too large ({len(mb)} > 512 B)")
            floppy[0:len(mb)] = mb
            if len(mb) < SEC_SIZE:
                floppy[len(mb):SEC_SIZE] = b"\x00" * (SEC_SIZE - len(mb))
        if olboot_path:
            ol_va, ol = extract_coff_flat(olboot_path)
            ol_padded = (len(ol) + SEC_SIZE - 1) & ~(SEC_SIZE - 1)
            if ol_padded > 16 * SEC_SIZE:
                raise RuntimeError(f"olboot image too large ({ol_padded} > 8192 B)")
            struct.pack_into(">II", floppy, SEC_SIZE, ol_va, ol_padded)
            floppy[2 * SEC_SIZE:2 * SEC_SIZE + len(ol)] = ol
            if len(ol) < ol_padded:
                floppy[2 * SEC_SIZE + len(ol):2 * SEC_SIZE + ol_padded] = b"\x00" * (ol_padded - len(ol))

    return bytes(floppy), missing


def main():
    ap = argparse.ArgumentParser(description="Master AT&T 3B2/400 SVR3.2 EU1..EU6 floppy images.")
    ap.add_argument("--root", required=True, help="Staged SVR3.2 root filesystem directory")
    ap.add_argument("--manifest", required=True, help="Path to svr32_floppies.json")
    ap.add_argument("--outdir", required=True, help="Output directory for EU1..EU6 .img files")
    ap.add_argument("--mboot", help="Path to built /lib/mboot (COFF or flat) for EU1")
    ap.add_argument("--olboot", help="Path to built /lib/olboot (COFF or flat) for EU1")
    ap.add_argument("--only", help="Comma-separated floppy names (e.g. EU1,EU2)")
    args = ap.parse_args()

    manifests = json.load(open(args.manifest, "r", encoding="utf-8"))
    os.makedirs(args.outdir, exist_ok=True)
    selected = args.only.split(",") if args.only else sorted(manifests.keys())

    for name in selected:
        spec = manifests[name]
        mboot = args.mboot or os.path.join(args.root, "lib", "mboot")
        olboot = args.olboot or os.path.join(args.root, "lib", "olboot")
        img, missing = build_floppy(
            name, spec, args.root,
            mboot if os.path.exists(mboot) else None,
            olboot if os.path.exists(olboot) else None,
        )
        out_path = os.path.join(args.outdir, f"Essential_Utilities_{name[2:]}.img")
        open(out_path, "wb").write(img)
        print(f"Wrote {out_path} ({len(img)} B, {len(spec['entries'])} entries, {len(missing)} missing)")
        if missing:
            print("  Missing:", ", ".join(missing[:10]), ("..." if len(missing) > 10 else ""))


if __name__ == "__main__":
    main()
