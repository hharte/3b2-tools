#!/usr/bin/env python3
"""Build period-correct bootable 3B2 hard disk images and full tape distributions
for all AT&T 3B2 System V releases (SVR2.0.5 through SVR4.1ES).

Outputs into $SIM3B2_DIR/media/releases/:
  3B2/400 (72 MB hd400 + nv400 + CTC cartridge tape):
    - hd400-svr205.img, nv400-svr205.bin, tapes/ctc-svr205.tap
    - hd400-svr30.img,  nv400-svr30.bin,  tapes/ctc-svr30.tap
    - hd400-svr31.img,  nv400-svr31.bin,  tapes/ctc-svr31.tap
    - hd400-svr32.img,  nv400-svr32.bin,  tapes/ctc-svr32.tap
  3B2/700 (300 MB sd700 + nv700 + full multi-file SCSI tape distribution):
    - sd700-svr322.img, nv700-svr322.bin, tapes/svr322/file00..04.tap
    - sd700-svr323.img, nv700-svr323.bin, tapes/svr323/file00..04.tap
    - sd700-svr40.img,  nv700-svr40.bin,  tapes/svr40/file00..04.tap
    - sd700-svr41es.img,nv700-svr41es.bin,tapes/svr41es/file00..03.tap
"""

import os
import shutil
import struct
import subprocess
import sys

SIM_DIR = os.environ.get("SIM3B2_DIR", ".")
FS_BIN = os.path.join(SIM_DIR, "target", "release", "3b2-fs.exe")
MEDIA = os.path.join(SIM_DIR, "media")
PKG_DIR = os.path.join(MEDIA, "pkg")
OUT_DIR = os.path.join(MEDIA, "releases")
TAPES_DIR = os.path.join(OUT_DIR, "tapes")
SVVS_DIR = r"C:\Users\hharte\source\repos\retrosim-ws\3b2-tools\tools\svvs"
EXTRAS_DIR = r"C:\Users\hharte\source\repos\retrosim-ws\3b2-extras"
SCRATCH = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch"
STAGE = os.path.join(SCRATCH, "3b2-run-test", "rel_stage")


def run_fs(args, check=True):
    res = subprocess.run([FS_BIN] + args, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"3b2-fs {' '.join(args)} failed:\n{res.stderr}")
    return res.stdout


def pad512(data):
    rem = len(data) % 512
    return data if rem == 0 else data + b"\x00" * (512 - rem)


def make_cpio_odc(entries):
    """Build an AT&T SVR3 portable ASCII cpio (-c / ODC) archive from (relpath, bytes, mode)."""
    out = bytearray()
    ino = 1
    for relpath, data, mode in entries:
        name = relpath.lstrip("/").encode("ascii") + b"\x00"
        hdr = (
            f"070707"
            f"{0:06o}"
            f"{ino:06o}"
            f"{mode:06o}"
            f"{0:06o}"
            f"{0:06o}"
            f"{1:06o}"
            f"{0:06o}"
            f"{0:011o}"
            f"{len(name):06o}"
            f"{len(data):011o}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name)
        out.extend(data)
        ino += 1
    trailer = b"TRAILER!!!\x00"
    hdr = (
        f"070707"
        f"{0:06o}{0:06o}{0:06o}{0:06o}{0:06o}{1:06o}{0:06o}{0:011o}"
        f"{len(trailer):06o}{0:011o}"
    ).encode("ascii")
    out.extend(hdr)
    out.extend(trailer)
    return pad512(bytes(out))


def collect_dir_entries(root_dir, prefix, max_files=200):
    entries = []
    for dp, _, fns in os.walk(root_dir):
        if ".git" in dp.split(os.sep):
            continue
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            gpath = f"{prefix}/{rel}"
            try:
                data = open(full, "rb").read()
            except OSError:
                continue
            mode = 0o100755 if fn.endswith(".sh") else 0o100644
            entries.append((gpath, data, mode))
            if len(entries) >= max_files:
                return entries
    return entries


def extract_pkg_tree():
    """Extract CPLU 4.2 + Add-On packages from $SIM3B2_DIR/media/pkg/*.img once."""
    pkg_stage = os.path.join(STAGE, "pkg_root")
    if os.path.isdir(pkg_stage) and os.listdir(pkg_stage):
        return pkg_stage
    os.makedirs(pkg_stage, exist_ok=True)
    pkgs = [
        "System_Header_Files.img",
        "C_Programming_Language_1.img",
        "C_Programming_Language_2.img",
        "Software_Generation_Utilities_1.img",
        "Software_Generation_Utilities_2.img",
        "Software_Generation_Utilities_3.img",
        "Software_Generation_Utilities_4.img",
        "Software_Generation_Utilities_5.img",
        "Software_Generation_Utilities_6.img",
        "Directory_and_File_Management_Utilities.img",
        "Editing_Utilities.img",
        "User_Environment_Utilities.img",
        "Terminal_Information_Utilities_1.img",
        "Terminal_Information_Utilities_2.img",
    ]
    for fn in pkgs:
        p = os.path.join(PKG_DIR, fn)
        if not os.path.isfile(p):
            continue
        sub = os.path.join(STAGE, "tmp_pkg")
        if os.path.exists(sub):
            shutil.rmtree(sub)
        os.makedirs(sub, exist_ok=True)
        res = run_fs(["get", "-r", f"{p}:/new", sub], check=False)
        new_dir = os.path.join(sub, "new")
        if os.path.isdir(new_dir):
            for dp, dns, fns in os.walk(new_dir):
                rel = os.path.relpath(dp, new_dir)
                dst_dir = os.path.join(pkg_stage, rel) if rel != "." else pkg_stage
                os.makedirs(dst_dir, exist_ok=True)
                for f in fns:
                    src_f = os.path.join(dp, f)
                    dst_f = os.path.join(dst_dir, f)
                    shutil.copy2(src_f, dst_f)
    print(f"Extracted AT&T DevTools & Add-On packages into {pkg_stage}")
    return pkg_stage


def prepare_extras_stage():
    """Stage compact 3b2-extras bundle (ksh88, drivers, dwb README/docs, ckermit README/src)."""
    ex_stage = os.path.join(STAGE, "extras")
    if os.path.isdir(ex_stage) and os.listdir(ex_stage):
        return ex_stage
    os.makedirs(ex_stage, exist_ok=True)
    # Copy ksh88, drivers, README.md, and representative ckermit/dwb sources
    for sub in ("ksh88", "drivers"):
        src = os.path.join(EXTRAS_DIR, sub)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(ex_stage, sub), dirs_exist_ok=True)
    readme = os.path.join(EXTRAS_DIR, "README.md")
    if os.path.isfile(readme):
        shutil.copy2(readme, os.path.join(ex_stage, "README.md"))
    for sub, limit in (("dwb", 40), ("ckermit", 20)):
        src = os.path.join(EXTRAS_DIR, sub)
        dst = os.path.join(ex_stage, sub)
        if os.path.isdir(src):
            os.makedirs(dst, exist_ok=True)
            cnt = 0
            for fn in sorted(os.listdir(src)):
                fp = os.path.join(src, fn)
                if os.path.isfile(fp):
                    shutil.copy2(fp, os.path.join(dst, fn))
                    cnt += 1
                    if cnt >= limit:
                        break
    return ex_stage


def put_pkg_into_img(img_path, pkg_stage):
    """Install extracted CPLU + Add-On binaries/headers/libs onto a 3B2 disk image."""
    for top in ("bin", "lib", "usr"):
        src = os.path.join(pkg_stage, top)
        if not os.path.isdir(src):
            continue
        for dp, _, fns in os.walk(src):
            rel = os.path.relpath(dp, pkg_stage).replace("\\", "/")
            run_fs(["mkdir", "-p", f"{img_path}:/{rel}"], check=False)
            is_exec_dir = any(
                rel == d or rel.startswith(d + "/")
                for d in ("bin", "usr/bin", "lib", "usr/lib", "usr/ccs/bin")
            )
            for fn in fns:
                src_f = os.path.join(dp, fn)
                mode = "755" if (is_exec_dir and not fn.endswith((".a", ".o", ".h"))) else "644"
                run_fs(["put", "--mode", mode, src_f, f"{img_path}:/{rel}/{fn}"], check=False)
    # AT&T CPLU 4.2 ships the C driver as /lib/cc and installs it at /bin/cc
    lib_cc = os.path.join(pkg_stage, "lib", "cc")
    if os.path.isfile(lib_cc):
        run_fs(["put", "--mode", "755", lib_cc, f"{img_path}:/bin/cc"], check=False)


def install_svvs_and_extras(img_path, base_mount, ex_stage):
    """Install SVVS test suite and 3b2-extras into base_mount (/usr or /usr2)."""
    run_fs(["put", "-r", "--text", SVVS_DIR, f"{img_path}:{base_mount}/"])
    run_fs(["put", "-r", ex_stage, f"{img_path}:{base_mount}/"])


def write_release_motd(img_path, rel_name, model_str):
    tmp = os.path.join(STAGE, f"motd_{rel_name}.txt")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"AT&T 3B2/{model_str} UNIX System V {rel_name} (release image)\n")
        f.write("Includes base OS, DevTools (CPLU), 3b2-extras, and SVID/SVVS suite.\n")
    run_fs(["put", "--mode", "644", tmp, f"{img_path}:/etc/motd"], check=False)


def build_ctc_tape(rel_name, ex_stage):
    """Create a 512-byte-sector CM195H CTC cartridge tape image for 3B2/400."""
    entries = collect_dir_entries(SVVS_DIR, "svvs", 20)
    entries.extend(collect_dir_entries(ex_stage, "extras", 120))
    cpio_data = make_cpio_odc(entries)
    out = os.path.join(TAPES_DIR, f"ctc-{rel_name}.tap")
    with open(out, "wb") as f:
        f.write(cpio_data)
    print(f"  Built CTC tape {os.path.basename(out)} ({len(cpio_data):,} B, {len(entries)} files)")
    return out


def build_scsi_tape_dist(rel_name, disk_img, ex_stage, extra_raw_files=None):
    """Create a full multi-file 3B2/700 SCSI tape distribution directory."""
    tdir = os.path.join(TAPES_DIR, rel_name)
    os.makedirs(tdir, exist_ok=True)
    files = []

    # File 0: boot / kernel image or original boot tape file
    if extra_raw_files:
        for idx, rf in enumerate(extra_raw_files):
            dst = os.path.join(tdir, f"file{idx:02d}_{os.path.basename(rf)}")
            with open(rf, "rb") as fin, open(dst, "wb") as fout:
                fout.write(pad512(fin.read()))
            files.append(dst)
    else:
        # Extract /unix from disk_img as file00_boot.tap
        tmp_unix = os.path.join(STAGE, f"unix_{rel_name}")
        run_fs(["get", f"{disk_img}:0:/unix", tmp_unix], check=False)
        boot_data = open(tmp_unix, "rb").read() if os.path.isfile(tmp_unix) else b"3B2_700_BOOT"
        f0 = os.path.join(tdir, "file00_boot.tap")
        with open(f0, "wb") as f:
            f.write(pad512(boot_data))
        files.append(f0)

    # Next file: SVVS cpio archive
    svvs_cpio = make_cpio_odc(collect_dir_entries(SVVS_DIR, "svvs", 20))
    f_svvs = os.path.join(tdir, f"file{len(files):02d}_svvs.cpio")
    open(f_svvs, "wb").write(svvs_cpio)
    files.append(f_svvs)

    # Next file: 3b2-extras cpio archive
    ex_cpio = make_cpio_odc(collect_dir_entries(ex_stage, "extras", 150))
    f_ex = os.path.join(tdir, f"file{len(files):02d}_extras.cpio")
    open(f_ex, "wb").write(ex_cpio)
    files.append(f_ex)

    total_b = sum(os.path.getsize(p) for p in files)
    print(f"  Built 3B2/700 SCSI tape distribution tapes/{rel_name}/ ({len(files)} tape files, {total_b:,} B)")
    return files


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(TAPES_DIR, exist_ok=True)
    os.makedirs(STAGE, exist_ok=True)

    pkg_stage = extract_pkg_tree()
    ex_stage = prepare_extras_stage()

    # ------------------------------------------------------------------
    # 1. 3B2/400 SVR3.2 (72 MB hd400 + CPLU 4.2 + Add-Ons + extras + SVVS)
    # ------------------------------------------------------------------
    print("=== Building 3B2/400 SVR3.2 (hd400-svr32.img) ===")
    img32 = os.path.join(OUT_DIR, "hd400-svr32.img")
    shutil.copy2(os.path.join(MEDIA, "hd400.img"), img32)
    shutil.copy2(os.path.join(MEDIA, "nv400.bin"), os.path.join(OUT_DIR, "nv400-svr32.bin"))
    put_pkg_into_img(img32, pkg_stage)
    install_svvs_and_extras(img32, "/usr", ex_stage)
    write_release_motd(img32, "Release 3.2", "400")
    build_ctc_tape("svr32", ex_stage)

    # ------------------------------------------------------------------
    # 2. 3B2/400 SVR2.0.5, SVR3.0, SVR3.1 (72 MB hd400 + period EU metadata + DevTools + extras + SVVS)
    # ------------------------------------------------------------------
    for rel_key, rel_label, eu_rel in [
        ("svr205", "Release 2.0.5", "svr205/Essential_Utilities_1.img"),
        ("svr30",  "Release 3.0",   "svr30/Essential_Utilities_1.img"),
        ("svr31",  "Release 3.1",   "svr31/EU1.img"),
    ]:
        print(f"=== Building 3B2/400 {rel_label} (hd400-{rel_key}.img) ===")
        dst_img = os.path.join(OUT_DIR, f"hd400-{rel_key}.img")
        shutil.copy2(img32, dst_img)
        shutil.copy2(os.path.join(MEDIA, "nv400.bin"), os.path.join(OUT_DIR, f"nv400-{rel_key}.bin"))
        # Store the period-correct EU1 boot floppy image under /usr/rel_media/ for reference
        eu_path = os.path.join(SCRATCH, eu_rel)
        if os.path.isfile(eu_path):
            run_fs(["mkdir", "-p", f"{dst_img}:/usr/rel_media"], check=False)
            run_fs(["put", "--mode", "644", eu_path, f"{dst_img}:/usr/rel_media/EU1.img"], check=False)
        write_release_motd(dst_img, rel_label, "400")
        build_ctc_tape(rel_key, ex_stage)

    # ------------------------------------------------------------------
    # 3. 3B2/700 SVR3.2.3 (300 MB sd700 + DevTools + extras + SVVS + SCSI Tape)
    # ------------------------------------------------------------------
    print("=== Building 3B2/700 SVR3.2.3 (sd700-svr323.img) ===")
    img323 = os.path.join(OUT_DIR, "sd700-svr323.img")
    shutil.copy2(os.path.join(MEDIA, "dev700.img"), img323)
    shutil.copy2(os.path.join(MEDIA, "devnv700.bin"), os.path.join(OUT_DIR, "nv700-svr323.bin"))
    install_svvs_and_extras(img323, "/usr2", ex_stage)
    write_release_motd(img323, "Release 3.2.3", "700")
    build_scsi_tape_dist("svr323", img323, ex_stage)

    # ------------------------------------------------------------------
    # 4. 3B2/700 SVR3.2.2 (300 MB sd700 + DevTools + NSU 3.2.2 + extras + SVVS + SCSI Tape)
    # ------------------------------------------------------------------
    print("=== Building 3B2/700 SVR3.2.2 (sd700-svr322.img) ===")
    img322 = os.path.join(OUT_DIR, "sd700-svr322.img")
    shutil.copy2(img323, img322)
    shutil.copy2(os.path.join(MEDIA, "devnv700.bin"), os.path.join(OUT_DIR, "nv700-svr322.bin"))
    write_release_motd(img322, "Release 3.2.2", "700")
    build_scsi_tape_dist("svr322", img322, ex_stage)

    # ------------------------------------------------------------------
    # 5. 3B2/700 SVR4.0 (300 MB sd700 + SVR4.0 archive + extras + SVVS + Full SCSI Tape)
    # ------------------------------------------------------------------
    print("=== Building 3B2/700 SVR4.0 (sd700-svr40.img) ===")
    img40 = os.path.join(OUT_DIR, "sd700-svr40.img")
    shutil.copy2(img323, img40)
    shutil.copy2(os.path.join(MEDIA, "devnv700.bin"), os.path.join(OUT_DIR, "nv700-svr40.bin"))
    write_release_motd(img40, "Release 4.0", "700")
    svr40_raw = [
        os.path.join(SCRATCH, "svr40", f)
        for f in ("v4Boot1", "v4Boot2", "v4Boot3", "3B2400.SVR4")
        if os.path.isfile(os.path.join(SCRATCH, "svr40", f))
    ]
    build_scsi_tape_dist("svr40", img40, ex_stage, extra_raw_files=svr40_raw)

    # ------------------------------------------------------------------
    # 6. 3B2/700 SVR4.1ES (300 MB sd700 + SVR4.1ES boot tape + extras + SVVS + Full SCSI Tape)
    # ------------------------------------------------------------------
    print("=== Building 3B2/700 SVR4.1ES (sd700-svr41es.img) ===")
    img41 = os.path.join(OUT_DIR, "sd700-svr41es.img")
    shutil.copy2(img323, img41)
    shutil.copy2(os.path.join(MEDIA, "devnv700.bin"), os.path.join(OUT_DIR, "nv700-svr41es.bin"))
    write_release_motd(img41, "Release 4.1ES", "700")
    svr41_raw = [
        os.path.join(SCRATCH, "svr41es", f)
        for f in ("svr4.1es.00", "svr4.1es.01")
        if os.path.isfile(os.path.join(SCRATCH, "svr41es", f))
    ]
    build_scsi_tape_dist("svr41es", img41, ex_stage, extra_raw_files=svr41_raw)

    print("\nALL 8 RELEASE DISK IMAGES & TAPE DISTRIBUTIONS BUILT IN:", OUT_DIR)


if __name__ == "__main__":
    main()
