#!/usr/bin/env python3
"""
AT&T WE 32100 (3B2) ELF Cross-Compiler Driver (m32cc)

Drives the authentic AT&T SVR4/SVR5 WE 32100 ELF SGS toolchain:
  - m32acomp.exe (32-bit ILP32 AT&T ANSI C compiler: acpp + acomp + cg)
  - m32as        (AT&T WE 32100 ELF assembler)
  - m32ld        (AT&T WE 32100 ELF linker)

Runs under WSL (or native Linux if m32acomp is native), translating paths
via `wslpath -m` for m32acomp.exe.
"""

import os
import sys
import tempfile
import subprocess
import shutil

DEFAULT_ACOMP = (
    "/mnt/c/Users/hharte/.gemini/antigravity-cli/brain/"
    "c8865389-036e-4223-a97d-442c575ab601/scratch/svr5/"
    "m32acomp_win32/m32acomp.exe"
)
DEFAULT_AS = os.path.expanduser(
    "~/svr5-sgs/svr4-sgs/usr/src/cmd/sgs/as/m32/m32as"
)
DEFAULT_LD = os.path.expanduser(
    "~/svr5-sgs/svr4-sgs/usr/src/cmd/sgs/ld/m32/m32ld"
)

ACOMP = os.environ.get("M32_ACOMP", DEFAULT_ACOMP)
AS = os.environ.get("M32_AS", DEFAULT_AS)
LD = os.environ.get("M32_LD", DEFAULT_LD)
SYSROOT = os.environ.get("M32_SYSROOT", "")


def to_acomp_path(p: str) -> str:
    """Convert a WSL path to a forward-slash Windows path for m32acomp.exe."""
    if not ACOMP.endswith(".exe"):
        return p
    ap = os.path.abspath(p)
    r = subprocess.run(
        ["wslpath", "-m", ap],
        capture_output=True,
        text=True,
        check=True,
    )
    return r.stdout.strip()


def run(cmd, verbose=False):
    if verbose:
        print("+", " ".join(cmd), file=sys.stderr)
    r = subprocess.run(cmd)
    if r.returncode != 0:
        sys.exit(r.returncode)


def main():
    args = sys.argv[1:]
    compile_only = False
    asm_only = False
    pp_only = False
    output = None
    verbose = False
    nostdinc = False
    nostdlib = False
    relocatable = False
    entry = None
    std_mode = "-Xt"

    inc_dirs = []
    defines = ["-Du3b2", "-DM32", "-Dunix"]
    undefs = []
    lib_dirs = []
    libs = []
    ld_flags = []
    acomp_extra = []
    inputs = []

    i = 0
    while i < len(args):
        a = args[i]
        if a == "-c":
            compile_only = True
        elif a == "-S":
            asm_only = True
        elif a == "-E":
            pp_only = True
        elif a == "-v":
            verbose = True
        elif a == "-r":
            relocatable = True
            ld_flags.append("-r")
        elif a == "-dn" or a == "-static":
            if "-dn" not in ld_flags:
                ld_flags.append("-dn")
        elif a == "-nostdinc":
            nostdinc = True
        elif a == "-nostdlib":
            nostdlib = True
        elif a in ("-O", "-O1", "-O2", "-g", "-s"):
            if a == "-s":
                ld_flags.append("-s")
        elif a in ("-Xa", "-Xt", "-Xc"):
            std_mode = a
        elif a == "-o":
            i += 1
            output = args[i]
        elif a.startswith("-o") and len(a) > 2:
            output = a[2:]
        elif a == "-e":
            i += 1
            entry = args[i]
        elif a == "-I":
            i += 1
            inc_dirs.append(args[i])
        elif a.startswith("-I"):
            inc_dirs.append(a[2:])
        elif a == "-D":
            i += 1
            defines.append("-D" + args[i])
        elif a.startswith("-D"):
            defines.append(a)
        elif a == "-U":
            i += 1
            undefs.append("-U" + args[i])
        elif a.startswith("-U"):
            undefs.append(a)
        elif a == "-L":
            i += 1
            lib_dirs.append(args[i])
        elif a.startswith("-L"):
            lib_dirs.append(a[2:])
        elif a.startswith("-l"):
            libs.append(a)
        elif a.startswith("-Wl,"):
            ld_flags.extend(a[4:].split(","))
        elif a == "-T" or a == "-M":
            ld_flags.append(a)
            i += 1
            ld_flags.append(args[i])
        elif a.startswith("-"):
            # ignore unknown warning flags like -Wall, -Wno-*
            if not a.startswith("-W"):
                acomp_extra.append(a)
        else:
            inputs.append(a)
        i += 1

    if not inputs:
        print("m32cc: no input files", file=sys.stderr)
        sys.exit(1)

    if SYSROOT and not nostdinc:
        inc_dirs.append(os.path.join(SYSROOT, "usr", "include"))

    tmpdir = tempfile.mkdtemp(prefix="m32cc_")
    try:
        objs = []
        for inp in inputs:
            ext = os.path.splitext(inp)[1]
            base = os.path.splitext(os.path.basename(inp))[0]
            if ext in (".o", ".a"):
                objs.append(inp)
                continue

            if ext in (".c", ".i"):
                cmd = [ACOMP, "-ds", "-dl", std_mode]
                cmd.extend(defines)
                cmd.extend(undefs)
                for d in inc_dirs:
                    cmd.append("-I" + to_acomp_path(d))
                cmd.extend(acomp_extra)
                if pp_only:
                    cmd.append("-E")
                    cmd.extend(["-i", to_acomp_path(inp)])
                    if output:
                        cmd.extend(["-o", to_acomp_path(output)])
                    run(cmd, verbose)
                    continue

                if asm_only:
                    s_out = output if (output and len(inputs) == 1) else (base + ".s")
                else:
                    s_out = os.path.join(tmpdir, base + ".s")

                cmd.extend(["-i", to_acomp_path(inp), "-o", to_acomp_path(s_out)])
                run(cmd, verbose)
                if asm_only:
                    continue
                s_file = s_out
            elif ext in (".s", ".S"):
                if ext == ".S":
                    s_file = os.path.join(tmpdir, base + ".s")
                    cmd = [ACOMP, "-E", std_mode]
                    cmd.extend(defines)
                    cmd.extend(undefs)
                    for d in inc_dirs:
                        cmd.append("-I" + to_acomp_path(d))
                    cmd.extend(["-i", to_acomp_path(inp), "-o", to_acomp_path(s_file)])
                    run(cmd, verbose)
                else:
                    s_file = inp
            else:
                objs.append(inp)
                continue

            if compile_only:
                o_out = output if (output and len(inputs) == 1) else (base + ".o")
            else:
                o_out = os.path.join(tmpdir, base + ".o")

            run([AS, "-o", o_out, s_file], verbose)
            objs.append(o_out)

        if pp_only or asm_only or compile_only:
            return

        out_exe = output or "a.out"
        ld_cmd = [LD]
        if not relocatable and "-dn" not in ld_flags:
            ld_cmd.append("-dn")
        ld_cmd.extend(ld_flags)
        if entry:
            ld_cmd.extend(["-e", entry])
        ld_cmd.extend(["-o", out_exe])

        if SYSROOT and not nostdlib and not relocatable:
            for crt in ("crt1.o", "crti.o", "values-Xt.o"):
                p = os.path.join(SYSROOT, "usr", "ccs", "lib", crt)
                if os.path.exists(p):
                    ld_cmd.append(p)

        ld_cmd.extend(objs)

        for d in lib_dirs:
            ld_cmd.append("-L" + d)
        if SYSROOT and not nostdlib and not relocatable:
            for d in ("usr/ccs/lib", "usr/lib", "lib"):
                p = os.path.join(SYSROOT, d)
                if os.path.isdir(p):
                    ld_cmd.append("-L" + p)

        ld_cmd.extend(libs)

        if SYSROOT and not nostdlib and not relocatable:
            if "-lc" not in libs:
                libc = os.path.join(SYSROOT, "usr", "ccs", "lib", "libc.a")
                if not os.path.exists(libc):
                    libc = os.path.join(SYSROOT, "usr", "lib", "libc.a")
                if os.path.exists(libc):
                    ld_cmd.append(libc)
            crtn = os.path.join(SYSROOT, "usr", "ccs", "lib", "crtn.o")
            if os.path.exists(crtn):
                ld_cmd.append(crtn)

        run(ld_cmd, verbose)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
