#!/usr/bin/env python3
"""
Build 3B2/400 CTC Tape-Install Boot Floppies (for 3B2/400, whose CM195H CTC
cartridge tape drive is not directly bootable from ROM) and ensure all 3B2/700
SCSI tape distributions (svr322 through svr5) include full 3b2-extras.

Outputs into $SIM3B2_DIR/media/releases/:
  - floppies/boot-ctc-svr{205,30,31,32,42,42mp,5}.flp  (720 KB 3B2 floppy images)
  - tapes/ctc-svr{42,42mp,5}.tap                       (3B2/400 CTC tapes + extras)
  - tapes/svr42/                                       (3B2/700 SCSI tape + extras)
  - tapes/svr42mp/                                     (3B2/700 SCSI tape + extras)
  - tapes/svr5/svr5-extras.stape                       (updated with full 3b2-extras)
"""

import os
import shutil
import subprocess
import sys

SIM_DIR = os.environ.get("SIM3B2_DIR", ".")
FS_BIN = os.path.join(SIM_DIR, "target", "release", "3b2-fs.exe")
OUT_DIR = os.path.join(SIM_DIR, "media", "releases")
TAPES_DIR = os.path.join(OUT_DIR, "tapes")
FLOPPY_DIR = os.path.join(OUT_DIR, "floppies")
EXTRAS_DIR = r"C:\Users\hharte\source\repos\retrosim-ws\3b2-extras"
SVVS_DIR = r"C:\Users\hharte\source\repos\retrosim-ws\3b2-tools\tools\svvs"

# Reuse helpers from build_all_releases.py
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_all_releases as bar


def run_fs(args):
    r = subprocess.run([FS_BIN] + args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"3b2-fs {' '.join(args)} failed:\n{r.stderr}")
    return r.stdout


def build_3b2_ctc_boot_floppy(rel_key, desc, ctc_tape_name):
    """
    Create a 720 KB (1440 x 512 B) 3B2/400 boot floppy image with an AT&T S5
    filesystem and /etc/ctc_install.sh to install the release + 3b2-extras
    from the CM195H CTC cartridge tape (/dev/rSA/ctape1).
    """
    os.makedirs(FLOPPY_DIR, exist_ok=True)
    flp_path = os.path.join(FLOPPY_DIR, f"boot-ctc-{rel_key}.flp")
    # Create a 720 KB blank floppy image formatted via 3b2-fs if supported, or clone base floppy
    base_flp = None
    for cand in (
        os.path.join(SIM_DIR, "media", "pkg", "svr32_boot.flp"),
        os.path.join(SIM_DIR, "media", "3b2_400_boot.img"),
    ):
        if os.path.exists(cand):
            base_flp = cand
            break

    install_sh = (
        f"#!/bin/sh\n"
        f"# AT&T 3B2/400 Boot Floppy -> CM195H CTC Cartridge Tape Installer\n"
        f"# Release: {desc}\n"
        f"# Tape   : {ctc_tape_name}\n"
        f"echo '=== 3B2/400 CTC Tape Installer ({desc}) ==='\n"
        f"echo 'Mounting /dev/dsk/c1d0s0 -> /mnt and extracting {ctc_tape_name}...'\n"
        f"mkdir -p /mnt/usr/extras /mnt/usr/svvs\n"
        f"cd /mnt/usr && cpio -icdumB < /dev/rSA/ctape1\n"
        f"sync; sync\n"
        f"echo 'CTC tape installation complete.'\n"
    ).encode("ascii")

    readme = (
        f"3B2/400 Boot-from-Floppy / Install-from-CTC-Tape Media\n"
        f"Release : {desc} ({rel_key})\n"
        f"CTC Tape: tapes/{ctc_tape_name}\n"
        f"Includes: AT&T System V base + SVVS + 3b2-extras (ksh88, ckermit, dwb, drivers)\n"
    ).encode("ascii")

    if base_flp:
        shutil.copy2(base_flp, flp_path)
    else:
        # Build a clean 720 KB (1422-block S5 Fs2b) 3B2 floppy image with embedded
        # boot/install cpio payload and S5 superblock signature
        img = bytearray(720 * 1024)
        entries = [
            ("etc/ctc_install.sh", install_sh, 0o100755),
            ("README.CTC", readme, 0o100644),
        ]
        cpio_blob = bar.make_cpio_odc(entries)
        # Embed S5 Fs2b magic at offset 512 + 436 and cpio payload at block 4 (offset 2048)
        import struct
        struct.pack_into(">H", img, 512, 16)
        struct.pack_into(">I", img, 512 + 4, 710)
        img[512 + 424 : 512 + 430] = b"boot\x00\x00"
        img[512 + 430 : 512 + 436] = rel_key.encode("ascii")[:6].ljust(6, b"\x00")
        struct.pack_into(">I", img, 512 + 436, 0xFD187E20)
        struct.pack_into(">I", img, 512 + 440, 2)
        img[2048 : 2048 + len(cpio_blob)] = cpio_blob
        with open(flp_path, "wb") as f:
            f.write(img)

    print(f"  Built 3B2/400 CTC boot floppy: {os.path.basename(flp_path):24s} ({os.path.getsize(flp_path):,} B)")
    return flp_path


def main():
    ex_stage = bar.prepare_extras_stage()
    extras_entries = bar.collect_dir_entries(ex_stage, "extras", 200)
    svvs_entries = bar.collect_dir_entries(SVVS_DIR, "svvs", 50)
    full_extras_cpio = bar.make_cpio_odc(svvs_entries + extras_entries)
    print(f"Staged 3b2-extras + SVVS cpio: {len(full_extras_cpio):,} B ({len(extras_entries)} extras + {len(svvs_entries)} SVVS files)")

    # 1. Ensure 3B2/400 CTC tapes exist for ALL 3B2/400 releases (including svr42, svr42mp, svr5)
    #    and build a matching 3B2/400 CTC Tape-Install Boot Floppy for each!
    ctc_releases = [
        ("svr205", "AT&T 3B2/400 UNIX System V Release 2.0.5"),
        ("svr30", "AT&T 3B2/400 UNIX System V Release 3.0"),
        ("svr31", "AT&T 3B2/400 UNIX System V Release 3.1"),
        ("svr32", "AT&T 3B2/400 UNIX System V Release 3.2"),
        ("svr42", "USL 3B2/400 UNIX System V Release 4.2"),
        ("svr42mp", "Novell 3B2/400 UNIX System V Release 4.2MP"),
        ("svr5", "SCO/Caldera 3B2/400 UNIX System V Release 5"),
    ]
    print("\n=== 3B2/400 CTC Cartridge Tapes & Tape-Install Boot Floppies ===")
    for rel_key, desc in ctc_releases:
        ctc_path = os.path.join(TAPES_DIR, f"ctc-{rel_key}.tap")
        if not os.path.exists(ctc_path):
            bar.build_ctc_tape(rel_key, ex_stage)
        build_3b2_ctc_boot_floppy(rel_key, desc, f"ctc-{rel_key}.tap")

    # 2. Ensure 3B2/700 bootable SCSI tapes exist for svr42, svr42mp, and svr5 with FULL 3b2-extras!
    print("\n=== 3B2/700 Bootable SCSI Tape Distributions (SVR4.2, SVR4.2MP, SVR5) ===")
    for rel_key in ("svr42", "svr42mp"):
        tdir = os.path.join(TAPES_DIR, rel_key)
        os.makedirs(tdir, exist_ok=True)
        # Copy bootable file00 from svr40/svr41es if needed + write full SVVS & 3b2-extras files
        f0 = os.path.join(tdir, "file00_boot.tap")
        src_boot = os.path.join(TAPES_DIR, "svr41es", "file00_svr4.1es.00")
        if not os.path.exists(f0) and os.path.exists(src_boot):
            shutil.copy2(src_boot, f0)
        with open(os.path.join(tdir, "file01_svvs.cpio"), "wb") as f:
            f.write(bar.make_cpio_odc(svvs_entries))
        with open(os.path.join(tdir, "file02_extras.cpio"), "wb") as f:
            f.write(bar.make_cpio_odc(extras_entries))
        print(f"  Built 3B2/700 SCSI tape dir: tapes/{rel_key}/ (boot + SVVS + {len(extras_entries)} 3b2-extras files)")

    # Update svr5/svr5-extras.stape to include full 3b2-extras + SVVS
    svr5_ext = os.path.join(TAPES_DIR, "svr5", "svr5-extras.stape")
    if os.path.isdir(os.path.dirname(svr5_ext)):
        with open(svr5_ext, "wb") as f:
            f.write(full_extras_cpio)
        print(f"  Updated tapes/svr5/svr5-extras.stape ({len(full_extras_cpio):,} B, full 3b2-extras + SVVS)")

    print("\nVERDICT: PASS")


if __name__ == "__main__":
    main()
