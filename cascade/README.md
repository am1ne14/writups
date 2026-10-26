# Cascade: making a tiny overflow do real work

*ImaginaryCTF 2025 · pwn*

At first glance, `cascade` looks almost too small to be interesting: one 64-byte stack buffer, one oversized `read`, and no obvious win function. The catch is that the binary gives us neither a libc leak nor a convenient `pop rdi; ret`. A normal ret2libc chain has nowhere to start.

The way out is to stop looking for a complete ROP chain. One short stretch of the vulnerable function already knows how to call `read(0, destination, 0x200)`. If I can control `rbp`, that stretch becomes a reusable arbitrary-write primitive. Two pivots later, the dynamic linker can be persuaded to resolve `system` for us.

> **Idea:** use the function's own `read` setup as a cascade of writable stages, forge the ELF relocation records in `.bss`, then turn the next `setvbuf()` call into `system("cat flag.txt")`.

## The useful part of a very small binary

The supplied source contains the whole memory-corruption bug:

```c
void vuln(void) {
    char buf[0x40];
    read(0, buf, 0x200);
}
```

The saved return address is 72 bytes from `buf`. The binary is non-PIE and lacks a stack canary, while NX is enabled and the GOT remains writable under partial RELRO.

| Mitigation | State | Consequence |
| --- | --- | --- |
| PIE | Off | Code, GOT, and `.bss` addresses are fixed. |
| Canary | Off | The 0x200-byte read reaches saved `rbp` and `rip`. |
| NX | On | Injecting stack shellcode is not useful. |
| RELRO | Partial | The `setvbuf` PLT slot can be rewritten. |

The important gadget is not a gadget farm; it is the middle of `vuln` itself:

```asm
401162: lea rax, [rbp - 0x40]
401166: mov edx, 0x200
40116b: mov rsi, rax
40116e: mov edi, 0
401173: call read@plt
401179: leave
40117a: ret
```

Returning to `0x401162` with a controlled frame pointer performs `read(0, rbp - 0x40, 0x200)`. Its trailing `leave; ret` then pivots into the bytes it just read. That is the entire primitive: write somewhere useful, pivot there, and repeat.

My first impulse was a conventional ret2libc attack. It went nowhere: there is no argument-loading gadget and no information leak. Once I treated this sequence as an input-driven state machine instead, the binary became much less restrictive.

## Three writes, three jobs

The solver uses the fixed writable page in two separate areas. `LOW` is the copy-relocation area around `stdout`; `HIGH` is near the top of the same writable mapping and leaves enough room below the stack for the dynamic loader's temporary state.

```mermaid
flowchart LR
    A[Overflow] --> B[read stage at LOW]
    B --> C[read stage at HIGH]
    C --> D[PLT0 resolves fake system relocation]
    D --> E[setvbuf@GOT becomes system]
    E --> F[main calls system("cat flag.txt")]
```

The first input only survives the original overflow. It sets `rbp = LOW + 0x40` and returns to the `read` setup. The second input, placed at `LOW`, does three things at once:

1. It replaces the `stdout` pointer at `0x404020` with a pointer to `"cat flag.txt"` stored beside it.
2. It provides another fake stack frame, so the reusable read sequence writes stage three at `HIGH`.
3. It contains a synthetic `Elf64_Rela`, `Elf64_Sym`, and the string `"system\0"`.

The fake relocation is aligned relative to `.rela.plt` and the fake symbol is aligned relative to `.dynsym`; those alignments make the relocation and symbol indices calculated by the loader point at our records. Its relocation type is `R_X86_64_JUMP_SLOT`, and its destination is `setvbuf@GOT`.

Stage three pivots to `HIGH`, enters PLT0 with the calculated relocation index, then returns through a plain `ret` to `main`. The resolver first invokes `system` with the harmless register state left by `read` (effectively `system(NULL)`), but, crucially, it patches `setvbuf@GOT` to `system`. On the subsequent pass through `main`, the program executes:

```c
setvbuf(stdout, NULL, _IONBF, 0);
```

`stdout` now points to our command string and the PLT entry now points to `system`, so that call becomes `system("cat flag.txt")`.

There is one fussy but important detail in the final chain: the extra `ret` restores the 16-byte stack alignment expected by libc. Without it, `system` can crash at an aligned SIMD instruction before printing anything. I also initially placed the final pivot too low in `.bss`; the dynamic loader's XSAVE scratch space reached into a read-only mapping. Moving it to `0x404f00` made the resolver stable.

The complete layout, including the structure packing and alignment calculations, is in [`solve.py`](solve.py). It uses only the Python standard library so the ret2dlresolve records remain visible instead of being hidden behind a framework helper.

## Reproducing the solve

The original challenge container is the reliable environment for this exploit—the host dynamic loader need not use the same resolver stack layout.

```sh
docker build -t ictf2025-cascade-local artifacts
./solve.py --docker
```

The chain intentionally has no clean post-`system` return path, so a segfault after the command runs is expected. The flag is printed first:

```text
Segmentation fault (core dumped)
ictf{i_h0pe_y0u_didnt_use_ret2dl_94b51175}
```

![Local run: the process crashes only after the command has printed the flag.](images/local-run.png)

## Files and provenance

[`artifacts/cascade.zip`](artifacts/cascade.zip) is the official [ImaginaryCTF 2025 challenge archive](https://github.com/ImaginaryCTF/ImaginaryCTF-2025-Challenges/tree/main/Pwn/cascade). The bundled ELF has SHA-256 `dfb3ccea81978c07f9dad8c22710d7488951ef65b9df4ad2b9efa3f07671b773`; [`artifacts/vuln.c`](artifacts/vuln.c) is the matching source used for the analysis. The original public host has since retired, so this article deliberately claims a local reproduction, not a live-service solve.
