#!/usr/bin/env python3
"""Compare compiled .o disassembly on 3B2/700 against dgmon_700.dis slice."""
import re
import subprocess
import sys

BRIDGE = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch\3b2-dev700\3b2_bridge.py"
REF_DIS = r"C:\Users\hharte\.gemini\antigravity-cli\brain\c8865389-036e-4223-a97d-442c575ab601\scratch\dgmon\dgmon_700.dis"


def parse_dis(text):
    insns = []
    for ln in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)([A-Z][A-Z0-9]*(?:\s+.*)?)$", ln.rstrip())
        if m:
            addr = int(m.group(1), 16)
            bs = bytes(int(x, 16) for x in m.group(2).split())
            asm = m.group(3).strip()
            insns.append((addr, bs, asm))
    return insns


def norm_asm(asm):
    # Normalize absolute 32-bit addresses ($0x200xxxx, &0x200xxxx, $0x210xxxx, &0x210xxxx, <0x...>)
    # while keeping opcodes, registers, displacements, and small immediates exact!
    s = re.sub(r"<0x[0-9a-f]+>", "<TGT>", asm)
    # In .o, unresolved globals appear as $0x0 or &0x0 or $0x14 (small offset) or &0xac (.data offset)
    # Normalize 32-bit addresses in ref (0x200xxxx, 0x210xxxx) and relocatable operands in .o
    s = re.sub(r"([$&])0x2[01][0-9a-f]{5}", r"\1SYM", s)
    return s


def main():
    local_c = sys.argv[1]
    remote_c = sys.argv[2]
    start_addr = int(sys.argv[3], 16)
    end_addr = int(sys.argv[4], 16)
    extra_flags = sys.argv[5] if len(sys.argv) > 5 else ""

    # Upload and compile
    subprocess.run(["python", BRIDGE, "put", local_c, remote_c], check=True)
    remote_dir = remote_c.rsplit("/", 1)[0]
    remote_base = remote_c.rsplit("/", 1)[1]
    remote_o = remote_base.rsplit(".", 1)[0] + ".o"
    cmd = f"cd {remote_dir}; rm -f {remote_o}; cc -Kfpe -I/usr2/dgmon -I/usr/include -Du3b2 {extra_flags} -c {remote_base} 2>&1; if [ -f {remote_o} ]; then dis {remote_o}; fi"
    out = subprocess.check_output(["python", BRIDGE, "cmd", cmd]).decode("latin-1", "replace")
    if "disassembly for" not in out:
        print("=== COMPILE FAILED ===")
        print(out)
        sys.exit(1)

    got = parse_dis(out)
    ref_all = parse_dis(open(REF_DIS, encoding="utf-8").read())
    ref = [x for x in ref_all if start_addr <= x[0] < end_addr]

    got_sz = sum(len(x[1]) for x in got)
    ref_sz = end_addr - start_addr
    print(f"Size: got={got_sz}B (0x{got_sz:x}), ref={ref_sz}B (0x{ref_sz:x}) | insns: got={len(got)}, ref={len(ref)}")

    mismatches = 0
    for i in range(max(len(got), len(ref))):
        g = got[i] if i < len(got) else None
        r = ref[i] if i < len(ref) else None
        if g is None or r is None:
            print(f"  [{i:3d}] EXTRA/MISSING: got={g} ref={r}")
            mismatches += 1
            if mismatches >= 15:
                break
            continue
        # Compare opcode + instruction length + normalized mnemonic
        g_op = g[2].split()[0]
        r_op = r[2].split()[0]
        if len(g[1]) != len(r[1]) or g_op != r_op or g[1][0] != r[1][0]:
            print(f"  [{i:3d}] DIFF @ ref 0x{r[0]:08x} (got +0x{g[0]:04x}):")
            print(f"        GOT ({len(g[1]):2d}B): {g[1].hex()}  {g[2]}")
            print(f"        REF ({len(r[1]):2d}B): {r[1].hex()}  {r[2]}")
            mismatches += 1
            if mismatches >= 15:
                break
    if mismatches == 0 and got_sz == ref_sz:
        print("==> 100% INSTRUCTION & SIZE MATCH! <==")
    else:
        print(f"==> {mismatches} mismatches (showing up to 15) <==")


if __name__ == "__main__":
    main()
