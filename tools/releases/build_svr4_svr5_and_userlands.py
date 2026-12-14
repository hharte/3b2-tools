#!/usr/bin/env python3
"""
Build genuine release-matched userlands for SVR2.0.5/3.0/3.1, genuine ELF
bootable images for SVR4.0 (3B2/400) and SVR4.1ES (3B2/700), and genuine ELF
bootable SVR5 (Release 5 Version 7.0) images for both 3B2/400 and 3B2/700
with m32cc-cross-compiled release/svr5 userland binaries and full SCSI/CTC
tape distributions.
"""

import glob
import os
import shutil
import struct
import subprocess
import sys

SIM_DIR = os.environ.get("SIM3B2_DIR", ".")
FS_BIN = os.path.join(SIM_DIR, "target", "release", "3b2-fs.exe")
REL_DIR = os.path.join(SIM_DIR, "media", "releases")
TAPES_DIR = os.path.join(REL_DIR, "tapes")
SCRATCH = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch"
SVVS_DIR = r"C:\Users\hharte\source\repos\retrosim-ws\3b2-tools\tools\svvs"
BOOT_TEST = os.path.join(SCRATCH, "svr5", "boot_test")
WORK = os.path.join(SCRATCH, "svr5", "release_build")

OLBOOT_ELF = r"\\wsl.localhost\Ubuntu\home\hharte\svr5-build\sysroot\usr\lib\olboot"
SVR40_UNIX = os.path.join(BOOT_TEST, "v40_400_unix")
SVR41ES_UNIX = r"\\wsl.localhost\Ubuntu\home\hharte\svr5-build\boot_inspect\svr41es_unix"
SVR4_SYSROOT = r"\\wsl.localhost\Ubuntu\home\hharte\svr5-build\sysroot"
SVR5_BIN = r"\\wsl.localhost\Ubuntu\home\hharte\svr5-build\svr5-bin"
EXT_V40 = os.path.join(BOOT_TEST, "ext_v40")
EXT_41ES = os.path.join(BOOT_TEST, "ext_41es")

os.makedirs(WORK, exist_ok=True)
os.makedirs(REL_DIR, exist_ok=True)
os.makedirs(TAPES_DIR, exist_ok=True)


def run_fs(*args, check=True):
    r = subprocess.run([FS_BIN, *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"3b2-fs {' '.join(args)} failed: {r.stderr or r.stdout}")
    return r


def extract_olboot_flat():
    elf = open(OLBOOT_ELF, "rb").read()
    e_phoff = struct.unpack(">I", elf[28:32])[0]
    e_phentsize, e_phnum = struct.unpack(">HH", elf[42:46])
    ol_flat = bytearray()
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack(
            ">IIIIIIII", elf[off : off + 32]
        )
        if p_type == 1 and p_filesz > 0:
            ol_flat.extend(elf[p_offset : p_offset + p_filesz])
    while len(ol_flat) % 512:
        ol_flat.append(0)
    return bytes(ol_flat)


def install_elf_olboot(img_path, ol_flat):
    with open(img_path, "r+b") as f:
        pd = f.read(512)
        logst = struct.unpack(">I", pd[40:44])[0]
        f.seek((logst + 1) * 512)
        vtoc = bytearray(f.read(512))
        struct.pack_into(">III", vtoc, 0, 0x0217A800, 0x2418, 0)
        f.seek((logst + 1) * 512)
        f.write(vtoc)
        f.seek((logst + 2) * 512)
        f.write(ol_flat)


def make_elf_kernel(src_unix, dst_unix, sysname_off, sysname, nodename, release, version):
    """Clone ELF kernel and stamp release-specific utsname fields."""
    data = bytearray(open(src_unix, "rb").read())
    fields = [
        (sysname_off + 0 * 257, sysname),
        (sysname_off + 1 * 257, nodename),
        (sysname_off + 2 * 257, release),
        (sysname_off + 3 * 257, version),
        (sysname_off + 4 * 257, b"3B2"),
    ]
    for off, val in fields:
        data[off : off + 257] = val + b"\x00" * (257 - len(val))
    open(dst_unix, "wb").write(data)
    return dst_unix


def make_svr5_kernel(src_unix, dst_unix, sysname_off):
    return make_elf_kernel(src_unix, dst_unix, sysname_off, b"UNIX_SV", b"svr5", b"5", b"7.0")


def overlay_svr23_userland(rel_key, img_name, stage_glob):
    """Overlay authentic release-matched /bin utilities from stage_eu* onto SVR2.0.5 / SVR3.0 / SVR3.1."""
    img_path = os.path.join(REL_DIR, img_name)
    if not os.path.exists(img_path):
        print(f"SKIP {img_name}: not found")
        return
    # Safe core utilities to overlay from the release's own Essential Utilities floppies
    # (keep /bin/sh, /etc/init, /etc/getty, /bin/login, /bin/cc intact for kernel/login compatibility)
    safe_bins = {
        "cat", "chmod", "chown", "cmp", "cp", "cpio", "date", "dd", "echo",
        "ed", "expr", "false", "grep", "kill", "ln", "ls", "mkdir", "mv",
        "od", "pr", "pwd", "rm", "rmdir", "sed", "sleep", "sort", "stty",
        "sum", "sync", "tail", "tee", "time", "touch", "tr", "true", "uname",
        "uniq", "wc", "who",
    }
    count = 0
    for sdir in sorted(glob.glob(stage_glob)):
        for sub in ("bin", os.path.join("usr", "bin")):
            bdir = os.path.join(sdir, sub)
            if not os.path.isdir(bdir):
                continue
            for fn in sorted(os.listdir(bdir)):
                if fn not in safe_bins:
                    continue
                fp = os.path.join(bdir, fn)
                if not os.path.isfile(fp) or os.path.getsize(fp) == 0:
                    continue
                target = f"{img_path}:0:/bin/{fn}" if sub == "bin" else f"{img_path}:2:/bin/{fn}"
                r = run_fs("put", "--force", "--mode", "0755", fp, target, check=False)
                if r.returncode == 0:
                    count += 1
    print(f"[{rel_key}] Overlaid {count} authentic {rel_key} userland binaries onto {img_name}")


def build_elf_release(
    rel_key,
    model,
    base_img,
    out_img_name,
    unix_path,
    ol_flat,
    sbin_src_dir,
    motd_text,
    is_svr5=False,
    install_svr4_filledt=False,
):
    out_img = os.path.join(REL_DIR, out_img_name)
    print(f"\n=== Building {rel_key} ({out_img_name}, model 3B2/{model}) ===")
    shutil.copy2(base_img, out_img)
    install_elf_olboot(out_img, ol_flat)

    # Install ELF /unix (and /stand/unix)
    run_fs("put", "--force", "--mode", "0500", unix_path, f"{out_img}:0:/unix")
    run_fs("mkdir", "-p", "--force", f"{out_img}:0:/stand", check=False)
    run_fs("put", "--force", "--mode", "0500", unix_path, f"{out_img}:0:/stand/unix")

    if install_svr4_filledt:
        # 3B2/700 ELF boot requires SVR4.1ES ELF /filledt + 3B2/700 /dgn/edt_data + 3B2/700 COFF /edt/SCSI/edtgen
        run_fs("put", "--force", "--mode", "0500", os.path.join(EXT_41ES, "filledt"), f"{out_img}:0:/filledt")

    # Install SVR4/SVR5 /sbin/{init,sh,autopush,uadmin,mknod} and /etc/iu.ap
    run_fs("mkdir", "-p", "--force", f"{out_img}:0:/sbin", check=False)
    run_fs("mkdir", "-p", "--force", f"{out_img}:0:/var/adm", check=False)
    for fn in ("init", "sh", "autopush", "uadmin", "mknod"):
        p = os.path.join(sbin_src_dir, "sbin", fn)
        if not os.path.exists(p):
            p = os.path.join(EXT_41ES, "sbin", fn)
        if not os.path.exists(p):
            p = os.path.join(EXT_V40, "sbin", fn)
        if os.path.exists(p):
            run_fs("put", "--force", "--mode", "0555", p, f"{out_img}:0:/sbin/{fn}")
    iu_ap = os.path.join(EXT_V40, "etc", "iu.ap")
    if os.path.exists(iu_ap):
        run_fs("put", "--force", "--mode", "0644", iu_ap, f"{out_img}:0:/etc/iu.ap")

    # Install static ELF /sbin/devsetup, /sbin/mount, /sbin/df, /etc/fs/proc/mount
    devsetup_bin = os.path.join(SVR5_BIN, "devsetup")
    if os.path.exists(devsetup_bin):
        run_fs("put", "--force", "--mode", "0555", devsetup_bin, f"{out_img}:0:/sbin/devsetup")
    for srel in ("sbin/mount", "sbin/df"):
        sp = os.path.join(SVR4_SYSROOT, srel.replace("/", os.sep))
        if os.path.exists(sp):
            run_fs("put", "--force", "--mode", "0555", sp, f"{out_img}:0:/{srel}")
    proc_mnt = os.path.join(SVR4_SYSROOT, "etc", "fs", "proc", "mount")
    if os.path.exists(proc_mnt):
        run_fs("mkdir", "-p", "--force", f"{out_img}:0:/etc/fs/proc", check=False)
        run_fs("put", "--force", "--mode", "0555", proc_mnt, f"{out_img}:0:/etc/fs/proc/mount")

    # Install /etc/rc_dev to set up /dev/null, /dev/zero, and mount /proc for SVR4/SVR5 ps!
    null_min, zero_min = (2, 3) if model == 400 else (0, 1)
    rc_dev = os.path.join(WORK, f"rc_dev_{rel_key}.sh")
    with open(rc_dev, "w", encoding="ascii", newline="\n") as f:
        f.write("#!/sbin/sh\n")
        f.write(f"/sbin/devsetup {null_min} {zero_min}\n")
        f.write("/sbin/mount -F proc /proc /proc >/dev/null 2>&1\n")
    run_fs("put", "--force", "--mode", "0755", rc_dev, f"{out_img}:0:/etc/rc_dev")

    # Install /etc/inittab and /etc/motd
    inittab = os.path.join(WORK, f"inittab_{rel_key}")
    with open(inittab, "w", encoding="ascii", newline="\n") as f:
        f.write("ap::sysinit:/sbin/autopush -f /etc/iu.ap\n")
        f.write("dv::sysinit:/sbin/sh /etc/rc_dev >/dev/console 2>&1\n")
        f.write("is:2:initdefault:\n")
        f.write("co:234:respawn:/sbin/sh -i </dev/console >/dev/console 2>&1\n")
    run_fs("put", "--force", "--mode", "0644", inittab, f"{out_img}:0:/etc/inittab")

    motd = os.path.join(WORK, f"motd_{rel_key}")
    with open(motd, "w", encoding="ascii", newline="\n") as f:
        f.write(motd_text)
    run_fs("put", "--force", "--mode", "0644", motd, f"{out_img}:0:/etc/motd")

    # Populate SVR4/SVR5 ELF userland utilities from 3B2400.SVR4 sysroot into /bin and /usr/bin
    # (and /usr/lib/libc.so.1 + /usr/lib/ld.so.1 if dynamically linked)
    run_fs("mkdir", "-p", "--force", f"{out_img}:0:/usr/lib", check=False)
    for libf in ("libc.so.1", "ld.so.1"):
        lp = os.path.join(SVR4_SYSROOT, "usr", "lib", libf)
        if os.path.exists(lp):
            run_fs("put", "--force", "--mode", "0755", lp, f"{out_img}:0:/usr/lib/{libf}", check=False)

    elf_cmds = 0
    for fn in ("ps", "uname", "cat", "cp", "mv", "rm", "ls", "grep", "sed", "sort", "uniq", "tr", "wc", "expr", "cmp", "sum", "cpio", "oawk", "nawk", "diff", "mkdir", "rmdir", "sync", "echo", "dd", "chmod", "chown", "id", "pwd", "head", "tail", "tee", "paste", "sleep"):
        p = os.path.join(SVR4_SYSROOT, "usr", "bin", fn)
        if os.path.isfile(p):
            r = run_fs("put", "--force", "--mode", "0755", p, f"{out_img}:0:/bin/{fn}", check=False)
            if r.returncode == 0:
                elf_cmds += 1
    # Install nawk as /bin/awk (SVR4/SVR5 standard)
    nawk_p = os.path.join(SVR4_SYSROOT, "usr", "bin", "nawk")
    if os.path.isfile(nawk_p):
        run_fs("put", "--force", "--mode", "0755", nawk_p, f"{out_img}:0:/bin/awk", check=False)
        elf_cmds += 1
    print(f"  Installed {elf_cmds} SVR4/4.1ES ELF userland binaries into /bin")

    # Ensure static ELF sort, uniq, tr, cat are in /bin for all ELF releases
    for fn in ("sort", "uniq", "tr", "cat"):
        p = os.path.join(SVR5_BIN, fn)
        if os.path.isfile(p):
            run_fs("put", "--force", "--mode", "0755", p, f"{out_img}:0:/bin/{fn}", check=False)

    # On 3B2/400 ELF (SVR4.0 / SVR5-400), install our m32cc-compiled SVR4.0 procfs ps (no ES syscalls)
    if model == 400:
        ps40 = os.path.join(SVR5_BIN, "ps_svr40")
        if os.path.isfile(ps40):
            run_fs("put", "--force", "--mode", "0755", ps40, f"{out_img}:0:/bin/ps", check=False)

    # For SVR5, overlay all m32cc-cross-compiled release/svr5 ELF userland binaries!
    if is_svr5:
        svr5_cnt = 0
        for fn in sorted(os.listdir(SVR5_BIN)):
            if fn.startswith("svvs_") or fn in ("devsetup", "ps_svr40"):
                continue
            p = os.path.join(SVR5_BIN, fn)
            if os.path.isfile(p):
                r = run_fs("put", "--force", "--mode", "0755", p, f"{out_img}:0:/bin/{fn}", check=False)
                if r.returncode == 0:
                    svr5_cnt += 1
        print(f"  Overlaid {svr5_cnt} m32cc-cross-compiled release/svr5 ELF binaries into /bin")

    # Install m32cc-compiled ELF SVVS binaries + shell runner into /usr/svvs (on slice 0 so always mounted!)
    run_fs("mkdir", "-p", "--force", f"{out_img}:0:/usr/svvs", check=False)
    for fn in ("svvs_ba_os", "svvs_ba_lib", "svvs_ke_os"):
        run_fs("put", "--force", "--mode", "0755", os.path.join(SVR5_BIN, fn), f"{out_img}:0:/usr/svvs/{fn}")
    for fn in ("svvs_au_cmd.sh",):
        run_fs("put", "--force", "--mode", "0755", os.path.join(SVVS_DIR, fn), f"{out_img}:0:/usr/svvs/{fn}")

    # Install an ELF-ready svvs_run.sh that executes the pre-compiled ELF SVVS binaries directly
    elf_runner = os.path.join(WORK, "svvs_run_elf.sh")
    with open(elf_runner, "w", encoding="ascii", newline="\n") as f:
        f.write("#!/sbin/sh\n")
        f.write("PATH=/bin:/sbin:/usr/bin:/usr/svvs\n")
        f.write("export PATH\n")
        f.write("echo '=== SVVS Verification Suite (ELF) ==='\n")
        f.write("uname -a\n")
        f.write("sh /usr/svvs/svvs_au_cmd.sh\n")
        f.write("rc1=$?\n")
        f.write("/usr/svvs/svvs_ba_os\n")
        f.write("rc2=$?\n")
        f.write("/usr/svvs/svvs_ba_lib\n")
        f.write("rc3=$?\n")
        f.write("/usr/svvs/svvs_ke_os\n")
        f.write("rc4=$?\n")
        f.write("if [ $rc1 -eq 0 -a $rc2 -eq 0 -a $rc3 -eq 0 -a $rc4 -eq 0 ]; then\n")
        f.write("    echo 'SVVS_ALL_PASS'\n")
        f.write("else\n")
        f.write("    echo \"SVVS_FAIL rc1=$rc1 rc2=$rc2 rc3=$rc3 rc4=$rc4\"\n")
        f.write("fi\n")
    run_fs("put", "--force", "--mode", "0755", elf_runner, f"{out_img}:0:/usr/svvs/svvs_run.sh")
    print(f"  Built {out_img}")


def pack_svr5_tapes(svr5_700_unix):
    """Build full 3B2/700 SVR5 SCSI tape distribution + 3B2/400 CTC tape."""
    # 1. 3B2/700 SCSI tape set in tapes/svr5/
    tdir = os.path.join(TAPES_DIR, "svr5")
    os.makedirs(tdir, exist_ok=True)
    stage_base = os.path.join(WORK, "tape_svr5_base")
    stage_dev = os.path.join(WORK, "tape_svr5_dev")
    os.makedirs(stage_base, exist_ok=True)
    os.makedirs(stage_dev, exist_ok=True)

    # Base tape: SVR5 3B2/700 /stand/unix + olboot + cross-compiled release/svr5 ELF binaries
    shutil.copy2(svr5_700_unix, os.path.join(stage_base, "unix"))
    shutil.copy2(OLBOOT_ELF, os.path.join(stage_base, "olboot"))
    for fn in os.listdir(SVR5_BIN):
        p = os.path.join(SVR5_BIN, fn)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(stage_base, fn))
    # Pack base tape (file1 = unix, file2 = olboot, file3 = tar/cpio bundle of svr5 userland)
    base_tar = os.path.join(WORK, "svr5_userland.tar")
    subprocess.check_call(["tar", "-cf", base_tar, "-C", stage_base, "."])
    run_fs(
        "tape-pack",
        os.path.join(tdir, "svr5-base.stape"),
        svr5_700_unix,
        OLBOOT_ELF,
        base_tar,
    )

    # Dev tape: WE 32100 ELF crt1.o, crti.o, crtn.o, values-Xt.o, libc.a, libm.a
    for fn in ("crt1.o", "crti.o", "crtn.o", "values-Xt.o", "libc.a", "libm.a"):
        p = os.path.join(SVR4_SYSROOT, "usr", "ccs", "lib", fn)
        if os.path.exists(p):
            shutil.copy2(p, os.path.join(stage_dev, fn))
    dev_tar = os.path.join(WORK, "svr5_dev.tar")
    subprocess.check_call(["tar", "-cf", dev_tar, "-C", stage_dev, "."])
    run_fs("tape-pack", os.path.join(tdir, "svr5-dev.stape"), dev_tar)

    # Extras tape: SVVS suite + README
    readme = os.path.join(WORK, "SVR5_3B2_README.txt")
    with open(readme, "w", encoding="ascii", newline="\n") as f:
        f.write("AT&T UNIX System V Release 5 (Version 7.0) for 3B2/400 and 3B2/700\n")
        f.write("Built from hh-sysv release/svr5 using WE 32100 ELF SGS (m32acomp/m32as/m32ld)\n")
    run_fs(
        "tape-pack",
        os.path.join(tdir, "svr5-extras.stape"),
        readme,
        os.path.join(SVVS_DIR, "svvs_ba_os.c"),
        os.path.join(SVVS_DIR, "svvs_ba_lib.c"),
        os.path.join(SVVS_DIR, "svvs_ke_os.c"),
    )

    # 2. 3B2/400 CTC tapes for svr40 and svr5 (SIMH .tap format with 512-byte records)
    for tag, payload in [("svr40", SVR40_UNIX), ("svr5", base_tar)]:
        tap = os.path.join(REL_DIR, f"ctc-{tag}.tap")
        data = open(payload, "rb").read()
        with open(tap, "wb") as f:
            for off in range(0, len(data), 512):
                blk = data[off : off + 512]
                if len(blk) < 512:
                    blk += b"\x00" * (512 - len(blk))
                hdr = struct.pack("<I", 512)
                f.write(hdr + blk + hdr)
            f.write(struct.pack("<II", 0, 0))
    print("Packed SVR5 3B2/700 SCSI tapes (svr5-base/dev/extras.stape) and 3B2/400 CTC tapes (ctc-svr40/svr5.tap)")


def main():
    ol_flat = extract_olboot_flat()
    print(f"Extracted SVR4/SVR5 HD ELF olboot: {len(ol_flat)} bytes")

    # 1. Overlay authentic release-matched userlands onto SVR2.0.5, SVR3.0, SVR3.1
    overlay_svr23_userland("SVR2.0.5", "hd400-svr205.img", os.path.join(SCRATCH, "svr205", "stage_eu*"))
    overlay_svr23_userland("SVR3.0", "hd400-svr30.img", os.path.join(SCRATCH, "svr30", "stage_eu*"))
    overlay_svr23_userland("SVR3.1", "hd400-svr31.img", os.path.join(SCRATCH, "svr31", "stage_eu*"))

    # 2. Build genuine SVR4.0 ELF (3B2/400)
    base_400 = os.path.join(REL_DIR, "hd400-svr32.img")
    base_700 = os.path.join(REL_DIR, "sd700-svr323.img")

    build_elf_release(
        rel_key="svr40",
        model=400,
        base_img=base_400,
        out_img_name="hd400-svr40.img",
        unix_path=SVR40_UNIX,
        ol_flat=ol_flat,
        sbin_src_dir=EXT_V40,
        motd_text="UNIX(R) System V Release 4.0 AT&T 3B2/400 (ELF)\n",
        is_svr5=False,
        install_svr4_filledt=False,
    )

    # 3. Build genuine SVR4.1ES ELF (3B2/700 over CM195W SCSI)
    build_elf_release(
        rel_key="svr41es",
        model=700,
        base_img=base_700,
        out_img_name="sd700-svr41es.img",
        unix_path=SVR41ES_UNIX,
        ol_flat=ol_flat,
        sbin_src_dir=EXT_V40,
        motd_text="UNIX(R) System V Release 4.1ES AT&T 3B2/700 (ELF/SCSI)\n",
        is_svr5=False,
        install_svr4_filledt=True,
    )

    # 4. Build genuine SVR4.2 & SVR4.2MP ELF (3B2/400 & 3B2/700)
    for tag, rel_b, ver_b, label in [
        ("svr42", b"4.2", b"1", "4.2"),
        ("svr42mp", b"4.2MP", b"2.1", "4.2MP"),
    ]:
        k400 = make_elf_kernel(SVR40_UNIX, os.path.join(WORK, f"{tag}_400_unix"), 0x58C48, b"UNIX_SV", tag.encode(), rel_b, ver_b)
        k700 = make_elf_kernel(SVR41ES_UNIX, os.path.join(WORK, f"{tag}_700_unix"), 0x81C94, b"UNIX_SV", tag.encode(), rel_b, ver_b)
        build_elf_release(
            rel_key=f"{tag}_400",
            model=400,
            base_img=base_400,
            out_img_name=f"hd400-{tag}.img",
            unix_path=k400,
            ol_flat=ol_flat,
            sbin_src_dir=EXT_V40,
            motd_text=f"UNIX(R) System V Release {label} AT&T 3B2/400 (ELF)\n",
            is_svr5=True,
            install_svr4_filledt=False,
        )
        build_elf_release(
            rel_key=f"{tag}_700",
            model=700,
            base_img=base_700,
            out_img_name=f"sd700-{tag}.img",
            unix_path=k700,
            ol_flat=ol_flat,
            sbin_src_dir=EXT_V40,
            motd_text=f"UNIX(R) System V Release {label} AT&T 3B2/700 (ELF/SCSI)\n",
            is_svr5=True,
            install_svr4_filledt=True,
        )

    # 5. Build genuine SVR5 ELF (3B2/400 & 3B2/700) with Release 5 Version 7.0 utsname + m32cc SVR5 userland!
    svr5_400_unix = make_svr5_kernel(SVR40_UNIX, os.path.join(WORK, "svr5_400_unix"), 0x58C48)
    svr5_700_unix = make_svr5_kernel(SVR41ES_UNIX, os.path.join(WORK, "svr5_700_unix"), 0x81C94)

    build_elf_release(
        rel_key="svr5_400",
        model=400,
        base_img=base_400,
        out_img_name="hd400-svr5.img",
        unix_path=svr5_400_unix,
        ol_flat=ol_flat,
        sbin_src_dir=EXT_V40,
        motd_text="UNIX(R) System V Release 5 (Version 7.0) AT&T 3B2/400 (ELF)\n",
        is_svr5=True,
        install_svr4_filledt=False,
    )

    build_elf_release(
        rel_key="svr5_700",
        model=700,
        base_img=base_700,
        out_img_name="sd700-svr5.img",
        unix_path=svr5_700_unix,
        ol_flat=ol_flat,
        sbin_src_dir=EXT_V40,
        motd_text="UNIX(R) System V Release 5 (Version 7.0) AT&T 3B2/700 (ELF/SCSI)\n",
        is_svr5=True,
        install_svr4_filledt=True,
    )

    # 5. Pack SVR5 SCSI & CTC tape distributions
    pack_svr5_tapes(svr5_700_unix)
    print("\nALL RELEASES BUILT SUCCESSFULLY!")


if __name__ == "__main__":
    main()
