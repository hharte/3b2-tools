# AT&T WE 32100 (`m32`) ELF Cross-Compiler (`m32sgs`)

`m32cc.py` drives the authentic AT&T SVR4/SVR5 WE 32100 (`m32`) ELF SGS
cross-compiler toolchain built from `hh-sysv`:

- **`m32acomp.exe`** — 32-bit ILP32 MSVC build of AT&T's `acpp` + `acomp` + `cg`
  (`release/svr4.0:usr/src/cmd/sgs/{acpp,acomp,cg}`), with the 3B2 zero-page
  NULL-pointer dereference in `cg/common/cost.c` (`bprt`) guarded for modern
  host OSes and binary LF output enabled.
- **`m32as`** — AT&T WE 32100 ELF assembler (`as/m32`), built under WSL.
- **`m32ld`** — AT&T WE 32100 ELF linker (`ld/m32` + `libelf.a`), built under WSL.
- **Startup objects & libraries** — `crt1.o`, `crti.o`, `crtn.o` assembled from
  `release/svr5:usr/src/3b2/lib/libc/m32/csu/` using `m4` (`m4.def`,
  `nonpic.def`, `ansi.def`) + `m32as`, paired with `values-Xt.o`, `libc.a`, and
  `libm.a`.

## Usage

```bash
M32_SYSROOT="$HOME/svr5-build/sysroot" python3 m32cc.py -O foo.c -o foo
file foo
# foo: ELF 32-bit MSB executable, AT&T WE32100, version 1 (SYSV), statically linked
```

Environment overrides: `M32_ACOMP`, `M32_AS`, `M32_LD`, `M32_SYSROOT`.
