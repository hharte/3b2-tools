#!/usr/bin/env python3
"""Boot every 3B2 System V release image (`run-3b2 --fast`),
attach CTC tape (3B2/400) or SCSI tape (3B2/700), run the full SVVS
verification suite, and report exact pass/fail results.
"""

import glob
import os
import shutil
import subprocess
import sys

SIM_DIR = os.environ.get("SIM3B2_DIR", ".")
RUN_BIN = os.path.join(SIM_DIR, "target", "release", "run-3b2.exe")
ROMS = os.path.join(SIM_DIR, "roms")
REL_DIR = os.path.join(SIM_DIR, "media", "releases")
TAPES_DIR = os.path.join(REL_DIR, "tapes")
WORK = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch\3b2-run-test\verify"


def run_release(name, model, img_name, nv_name, svvs_path, tape_args, elf_shell=False):
    os.makedirs(WORK, exist_ok=True)
    # Run on copies so release images stay clean and unmounted
    img_src = os.path.join(REL_DIR, img_name)
    nv_src = os.path.join(REL_DIR, nv_name)
    if not os.path.exists(nv_src):
        nv_src = os.path.join(SIM_DIR, "media", "nv400.bin" if model == 400 else "nv700.bin")
    img_tmp = os.path.join(WORK, f"run_{img_name}")
    nv_tmp = os.path.join(WORK, f"run_{nv_name}")
    shutil.copy2(img_src, img_tmp)
    shutil.copy2(nv_src, nv_tmp)

    script_path = os.path.join(WORK, f"script_{name}.txt")
    with open(script_path, "w", encoding="ascii", newline="\n") as f:
        if elf_shell:
            f.write("expect # \n")
            f.write(f"send cat /etc/motd; /sbin/sh {svvs_path}/svvs_run.sh\\n\n")
            f.write("expect # \n")
            f.write("send /bin/sync; /bin/sync\\n\n")
            f.write("expect # \n")
            f.write("quit\n")
        else:
            f.write("expect Console Login:\n")
            f.write("send root\\r\n")
            f.write("expect #\n")
            f.write(f"send cat /etc/motd; sh {svvs_path}/svvs_run.sh\\r\n")
            f.write("expect #\n")
            f.write("send sync; sync\\r\n")
            f.write("expect #\n")
            f.write("quit\n")

    rom = os.path.join(ROMS, "3b2_400.bin" if model == 400 else "3b2_700.bin")
    cmd = [
        RUN_BIN,
        "--model", str(model),
        "--rom", rom,
        "--mem", "4" if model == 400 else "16",
        "--nvram", nv_tmp,
        "--fast",
        "--script", script_path,
        "--max", "1500000000",
    ]
    if model == 400:
        cmd.extend(["--hd", img_tmp])
    else:
        cmd.extend(["--sdisk", f"0:{img_tmp}"])
    cmd.extend(tape_args)

    res = subprocess.run(cmd, capture_output=True, encoding="latin-1", errors="replace", timeout=180)
    out = res.stdout + "\n" + res.stderr
    log_path = os.path.join(WORK, f"log_{name}.txt")
    with open(log_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)

    passed = "SVVS_ALL_PASS" in out
    # Extract summary lines
    sums = [ln.strip() for ln in out.splitlines() if "SUMMARY:" in ln or "SVVS_" in ln or "AT&T 3B2" in ln or "UNIX_SV" in ln or "UNIX(R) System V" in ln]
    print(f"=== {name} (3B2/{model}) : {'PASS' if passed else 'FAIL'} ===", flush=True)
    for s in sums:
        print(f"  {s}", flush=True)
    if not passed:
        print("  --- Tail of output ---", flush=True)
        for ln in out.splitlines()[-25:]:
            print("   ", ln, flush=True)
    # Clean up large temp disk copy immediately to save disk space
    try:
        os.remove(img_tmp)
        os.remove(nv_tmp)
    except OSError:
        pass
    return passed


def main():
    os.makedirs(WORK, exist_ok=True)
    tests = [
        ("svr205",   400, "hd400-svr205.img",  "nv400-svr205.bin",  "/usr/svvs",  [], False),
        ("svr30",    400, "hd400-svr30.img",   "nv400-svr30.bin",   "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(TAPES_DIR, "ctc-svr30.tap")],  False),
        ("svr31",    400, "hd400-svr31.img",   "nv400-svr31.bin",   "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(TAPES_DIR, "ctc-svr31.tap")],  False),
        ("svr32",    400, "hd400-svr32.img",   "nv400-svr32.bin",   "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(TAPES_DIR, "ctc-svr32.tap")],  False),
        ("svr322",   700, "sd700-svr322.img",  "nv700-svr322.bin",  "/usr2/svvs", ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr322", "*"))))], False),
        ("svr323",   700, "sd700-svr323.img",  "nv700-svr323.bin",  "/usr2/svvs", ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr323", "*"))))], False),
        ("svr40",       400, "hd400-svr40.img",   "nv400-svr40.bin",   "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(REL_DIR, "ctc-svr40.tap")], True),
        ("svr41es",     700, "sd700-svr41es.img", "nv700-svr41es.bin", "/usr/svvs",  ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr41es", "*"))))], True),
        ("svr42_400",   400, "hd400-svr42.img",   "nv400-svr42.bin",   "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(REL_DIR, "ctc-svr5.tap")], True),
        ("svr42_700",   700, "sd700-svr42.img",   "nv700-svr42.bin",   "/usr/svvs",  ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr5", "*"))))], True),
        ("svr42mp_400", 400, "hd400-svr42mp.img", "nv400-svr42mp.bin", "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(REL_DIR, "ctc-svr5.tap")], True),
        ("svr42mp_700", 700, "sd700-svr42mp.img", "nv700-svr42mp.bin", "/usr/svvs",  ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr5", "*"))))], True),
        ("svr5_400",    400, "hd400-svr5.img",    "nv400-svr5.bin",    "/usr/svvs",  ["--ctc", "2", "--ctape", os.path.join(REL_DIR, "ctc-svr5.tap")], True),
        ("svr5_700",    700, "sd700-svr5.img",    "nv700-svr5.bin",    "/usr/svvs",  ["--stape", "4:" + ",".join(sorted(glob.glob(os.path.join(TAPES_DIR, "svr5", "*"))))], True),
    ]
    only = set(sys.argv[1:])
    all_ok = True
    ran = 0
    for args in tests:
        if only and args[0] not in only:
            continue
        ran += 1
        if not run_release(*args):
            all_ok = False
    print(f"\nOVERALL: ALL {ran} RELEASES PASSED SVVS!" if all_ok else "\nOVERALL: SOME RELEASES FAILED")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
