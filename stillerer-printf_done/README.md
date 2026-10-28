# stillerer-printf: a return-to-win with no addresses to send

*ImaginaryCTF 2025

The handout contains a C program, its compiled binary, and a Python wrapper. The bug is `printf(buf)`: input is treated as a format string. The wrapper makes exploiting it harder. It accepts one ASCII payload, runs it in 200 fresh processes, and gives us the flag only if at least 196 runs reach `win` successfully.

PIE lets address-space layout randomization, or ASLR, move the program on each run. Full RELRO makes the Global Offset Table (GOT), which holds library function addresses, read-only. We also cannot use a child's output to adapt a second payload. The exploit has to build the pointer it needs from values already on the stack.

> **Idea:** use format-string writes to create a pointer to `printf`'s saved return address, then change its last byte from `0xf9` to `0x09`. That redirects the return to `win` without knowing the program's base address.

## The constraints are the challenge

The vulnerable program accepts a declared length below `0x300`, reads up to that many bytes into a stack buffer, and passes the buffer directly to `printf`:

```c
read(0, buf, 4);
sz = atoi(buf);
if (sz < 0x300) {
    read(0, buf, sz);
    buf[sz - 1] = '\0';
    printf(buf);
    _exit(0);
}
```

| Constraint | Why it matters |
| --- | --- |
| PIE | A full `win` address is unavailable under ASLR. |
| Full RELRO | A GOT overwrite is off the table. |
| One ASCII payload | We cannot reliably append arbitrary 64-bit pointers. |
| No adaptive second payload | A printed address cannot help us construct the input for that same process. |
| 196/200 gate | Reaching `win` once is not enough. |

`win` is at `base + 0x1209`; the instruction after `call printf` is `base + 0x12f9`. The base is page-aligned, so these addresses differ only in their low byte even when ASLR moves the program. One byte is enough to redirect the return.

The target is `printf`'s return address, not `main`'s. After `printf` returns normally, the program calls `_exit(0)`, so it never returns through `main`'s saved address. `win` copies a fresh token from `secret.txt` into `win.txt`; the wrapper checks that the two files match. It prints the challenge flag only after enough successful copies.

The wrapper reads the declared length separately from the payload line. The format directives occupy 292 ASCII bytes, but the solver declares **452** bytes. `read` may return fewer bytes than requested, and the C program ignores its return value. It still writes a NUL at `buf[451]`, beyond the supplied directives. This length and the wrapper's newline handling are part of the payload's stack layout; replacing 452 with the string length changes that layout.

## Letting the stack point at itself

`printf` keeps a count of the characters it has printed. `%n` writes that count through a pointer argument; `%hn` writes the low 16 bits and `%hhn` writes the low eight bits. Although the program supplies no arguments after `buf`, the format directives make `printf` read the register and stack slots where it expects those arguments to be. This is undefined behavior in C, and the exploit depends on the challenge's particular binary and libc.

The payload starts with `%c` directives to advance through those slots. `%64914c` adds 64,914 characters to the count. `%*c` takes its field width from another argument, so a stack value can influence the count without being leaked back to us. The following `%hn` changes the low two bytes of an existing pointer. Keeping its upper bytes lets the payload work with a randomized stack address.

The next part arranges the byte count and the width value used by the final writes. In the intended stack layout, the return-address slot ends in hexadecimal `8`: the calling convention aligns the stack to 16 bytes before `call`, and `call` pushes an eight-byte return address. Multiplying a byte ending in `8` by 16 removes its unknown upper nibble. The payload accounts for one copy of that value, adds it another fifteen times, then adds `0x89`:

```text
(0x?8 × 16) mod 256 = 0x80
(0x80 + 0x89) mod 256 = 0x09
```

Here `?` is the unknown upper nibble, and `mod 256` means we keep only one byte. The final `%106$hhn` uses argument 106 as a pointer and writes `0x09` through it. If the earlier writes have built the intended pointer, this changes `printf`'s saved return address to `win`.

The payload is intentionally built in named sections rather than pasted as an opaque string:

```python
walk_to_pointer = b"%c" * (5 + 0x37)
forge_return_slot = b"%64914c%*c" + b"%c" * 10 + b"%hn"
normalize_low_byte = b"%c" * 16 + b"%hhn"
shift_nibble = b"%*97$c" * 15
overwrite_return_lsb = b"%137c%106$hhn"
```

`%*97$c` takes its width from argument 97; repeating it fifteen times supplies the repeated additions above. `%137c` supplies `0x89`, and `%106$hhn` performs the final byte write. [`solve.py`](solve.py) joins these sections and sends them with the required declared length.

The supplied solver describes the pointer relationships these constants rely on, but the repository has no debugger trace mapping every argument slot through the intermediate writes. The arithmetic and the two code offsets can be checked directly; the exact stack-pointer construction remains tied to the original runtime. In particular, this mixture of sequential and positional format arguments is not portable `printf` usage.

## Reliability is part of the exploit

The wrapper repeats the attack 200 times with fresh process state and accepts only `passed > 195`. The original write-up reports local runs with 196, 198, and 199 successes, so it describes the payload as probabilistic rather than guaranteed.

The included screenshot shows **194/200**, which fails the gate. I kept it because it shows why a single successful process is not enough. The original account says a 196/200 transcript was recorded separately, but that transcript and the reported 198/200 and 199/200 runs are not included here. The screenshot supports partial success, not an accepted solve.

![A genuine 194/200 local rerun—the exploit is probabilistic near the service threshold.](images/local-run.png)

## Reproduce it locally

From this directory, build the original image and expose its wrapper. The challenge's nsjail configuration requires privileged Docker for this local test.

```sh
docker build -t ictf2025-stillerer-local artifacts
docker run --rm --privileged -p 31337:1337 ictf2025-stillerer-local
```

Then run:

```sh
./solve.py 127.0.0.1 31337
```

Check the final `Total:` line, the acceptance message, and the flag. A run below 196 passes has not met the challenge's success condition, even if most child processes reached `win`.

The exact handout, runner, source, and binary are retained in [`artifacts/`](artifacts/). The ELF SHA-256 is `ae6a536d09240759fd927e3357ecdd5b2a4c44096d406d76cd0d2db57702a86d`, and the upstream [ImaginaryCTF archive](https://github.com/ImaginaryCTF/ImaginaryCTF-2025-Challenges/tree/main/Pwn/stillerer-printf) is the source of record. The historical public hostname is retired; this write-up makes only a local reproducibility claim.
