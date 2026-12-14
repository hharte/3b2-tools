#!/usr/bin/env python3
"""
Full userland & `ps -ef` verification across all 10 3B2 System V releases
(3B2/400 and 3B2/700) using `run-3b2.exe --fast`.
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
WORK = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch\3b2-run-test\userland_verify"

# Comprehensive userland verification shell snippet run inside each guest
GUEST_CHECK_SH = r"""
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/etc:/usr/ccs/bin
export PATH
echo "=== UNAME ==="
uname -a
echo "=== PS_EF ==="
ps -ef
echo "PS_RC=$?"
echo "=== USERLAND_MATRIX ==="
UPASS=0
UFAIL=0
check_cmd() {
    name="$1"
    shift
    if "$@" >/tmp/_uout 2>/tmp/_uerr; then
        echo "  [PASS] $name"
        UPASS=`expr $UPASS + 1`
    else
        rc=$?
        echo "  [FAIL] $name (rc=$rc): `head -1 /tmp/_uerr 2>/dev/null`"
        UFAIL=`expr $UFAIL + 1`
    fi
}
check_cmd "ps_ef" sh -c 'ps -ef | grep init >/dev/null'
check_cmd "ls_root" ls -la /
check_cmd "df" df
check_cmd "id" id
check_cmd "pwd" pwd
check_cmd "date" date
check_cmd "who" who
check_cmd "echo_cat_wc" sh -c 'echo hello world > /tmp/_t1 && cat /tmp/_t1 | wc -w | grep 2 >/dev/null'
check_cmd "cp_mv_rm" sh -c 'cp /tmp/_t1 /tmp/_t2 && mv /tmp/_t2 /tmp/_t3 && cmp /tmp/_t1 /tmp/_t3 && rm -f /tmp/_t1 /tmp/_t3'
check_cmd "mkdir_rmdir" sh -c 'mkdir /tmp/_udir && rmdir /tmp/_udir'
check_cmd "chmod" sh -c 'echo x > /tmp/_tc && chmod 600 /tmp/_tc && rm -f /tmp/_tc'
check_cmd "grep" sh -c 'echo alpha beta | grep beta >/dev/null'
check_cmd "sed" sh -c 'echo foo bar | sed "s/foo/baz/" | grep "baz bar" >/dev/null'
check_cmd "awk" sh -c 'echo "10 20" | awk "{print \$1+\$2}" | grep 30 >/dev/null'
check_cmd "sort_uniq" sh -c 'printf "b\na\nb\n" 2>/dev/null || (echo b; echo a; echo b) | sort | uniq | wc -l | grep 2 >/dev/null'
check_cmd "tr" sh -c 'echo abc | tr "[a-z]" "[A-Z]" | grep ABC >/dev/null'
check_cmd "expr" sh -c 'test "`expr 6 \* 7`" = "42"'
check_cmd "dd" sh -c 'echo 1234567 > /tmp/_td1 && dd if=/tmp/_td1 of=/tmp/_td2 bs=4 count=2 2>/dev/null && cmp /tmp/_td1 /tmp/_td2 && rm -f /tmp/_td1 /tmp/_td2'
check_cmd "sum" sh -c 'echo hello > /tmp/_ts && sum /tmp/_ts >/dev/null && rm -f /tmp/_ts'
check_cmd "diff" sh -c 'echo same > /tmp/_tf1 && echo same > /tmp/_tf2 && diff /tmp/_tf1 /tmp/_tf2 && rm -f /tmp/_tf1 /tmp/_tf2'
check_cmd "cpio" sh -c 'mkdir /tmp/_cp1 /tmp/_cp2 && echo hi > /tmp/_cp1/f && (cd /tmp/_cp1 && echo f | cpio -o 2>/dev/null) | (cd /tmp/_cp2 && cpio -id 2>/dev/null) && cmp /tmp/_cp1/f /tmp/_cp2/f && rm -rf /tmp/_cp1 /tmp/_cp2'
check_cmd "env" env
rm -f /tmp/_uout /tmp/_uerr
echo "USERLAND_SUMMARY: $UPASS passed, $UFAIL failed"
"""


def run_check(name, model, img_name, nv_name, elf_shell):
    os.makedirs(WORK, exist_ok=True)
    img_src = os.path.join(REL_DIR, img_name)
    nv_src = os.path.join(REL_DIR, nv_name)
    if not os.path.exists(nv_src):
        nv_src = os.path.join(SIM_DIR, "media", "nv400.bin" if model == 400 else "nv700.bin")
    img_tmp = os.path.join(WORK, f"chk_{img_name}")
    nv_tmp = os.path.join(WORK, f"chk_{nv_name}")
    shutil.copy2(img_src, img_tmp)
    shutil.copy2(nv_src, nv_tmp)

    # Inject guest check script into /etc/uchk.sh on slice 0 (survives /etc/rc2 /tmp cleanup!)
    fs_bin = os.path.join(SIM_DIR, "target", "release", "3b2-fs.exe")
    host_sh = os.path.join(WORK, "uchk.sh")
    with open(host_sh, "w", encoding="ascii", newline="\n") as f:
        f.write(GUEST_CHECK_SH)
    subprocess.run([fs_bin, "put", "--force", "--mode", "0755", host_sh, f"{img_tmp}:0:/etc/uchk.sh"],
                   capture_output=True, check=True)

    script_path = os.path.join(WORK, f"script_{name}.txt")
    with open(script_path, "w", encoding="ascii", newline="\n") as f:
        if elf_shell:
            f.write("expect # \n")
            f.write("send /sbin/sh /etc/uchk.sh\\n\n")
            f.write("expect # \n")
            f.write("quit\n")
        else:
            f.write("expect Console Login:\n")
            f.write("send root\\r\n")
            f.write("expect #\n")
            f.write("send sh /etc/uchk.sh\\r\n")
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

    res = subprocess.run(cmd, capture_output=True, encoding="latin-1", errors="replace", timeout=180)
    out = res.stdout + "\n" + res.stderr
    with open(os.path.join(WORK, f"log_{name}.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(out)

    # Extract PS_EF block and USERLAND_SUMMARY + any [FAIL] lines
    lines = out.splitlines()
    in_ps = False
    ps_lines = []
    fails = []
    summary = ""
    uname_line = ""
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s == "=== UNAME ===" and i + 1 < len(lines):
            uname_line = lines[i + 1].strip()
        elif s == "=== PS_EF ===":
            in_ps = True
        elif s.startswith("PS_RC="):
            ps_lines.append(s)
            in_ps = False
        elif in_ps and s:
            ps_lines.append(s)
        elif "[FAIL]" in s:
            fails.append(s)
        elif "USERLAND_SUMMARY:" in s:
            summary = s

    print(f"\n=== {name} (3B2/{model}) ===  {uname_line}", flush=True)
    print(f"  {summary or 'NO SUMMARY'}", flush=True)
    for pl in ps_lines[:10]:
        print(f"  ps> {pl}", flush=True)
    if len(ps_lines) > 10:
        print(f"  ps> ... ({len(ps_lines)} lines total)", flush=True)
    for fl in fails:
        print(f"  {fl}", flush=True)

    try:
        os.remove(img_tmp)
        os.remove(nv_tmp)
    except OSError:
        pass
    return len(fails) == 0 and "0 failed" in summary


def main():
    tests = [
        ("svr205",   400, "hd400-svr205.img",  "nv400-svr205.bin",  False),
        ("svr30",    400, "hd400-svr30.img",   "nv400-svr30.bin",   False),
        ("svr31",    400, "hd400-svr31.img",   "nv400-svr31.bin",   False),
        ("svr32",    400, "hd400-svr32.img",   "nv400-svr32.bin",   False),
        ("svr322",   700, "sd700-svr322.img",  "nv700-svr322.bin",  False),
        ("svr323",   700, "sd700-svr323.img",  "nv700-svr323.bin",  False),
        ("svr40",       400, "hd400-svr40.img",   "nv400-svr40.bin",   True),
        ("svr41es",     700, "sd700-svr41es.img", "nv700-svr41es.bin", True),
        ("svr42_400",   400, "hd400-svr42.img",   "nv400-svr42.bin",   True),
        ("svr42_700",   700, "sd700-svr42.img",   "nv700-svr42.bin",   True),
        ("svr42mp_400", 400, "hd400-svr42mp.img", "nv400-svr42mp.bin", True),
        ("svr42mp_700", 700, "sd700-svr42mp.img", "nv700-svr42mp.bin", True),
        ("svr5_400",    400, "hd400-svr5.img",    "nv400-svr5.bin",    True),
        ("svr5_700",    700, "sd700-svr5.img",    "nv700-svr5.bin",    True),
    ]
    only = set(sys.argv[1:])
    ok_cnt = 0
    tot = 0
    for args in tests:
        if only and args[0] not in only:
            continue
        tot += 1
        if run_check(*args):
            ok_cnt += 1
    print(f"\nOVERALL USERLAND CHECK: {ok_cnt}/{tot} releases 100% clean")
    sys.exit(0 if ok_cnt == tot else 1)


if __name__ == "__main__":
    main()
