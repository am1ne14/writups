# stillerer-printf: a return-to-win with no addresses to send

*ImaginaryCTF 2025 · pwn · 3 solves*

`stillerer-printf` looks like a format-string challenge until its wrapper removes the usual escape hatches. The input must be ASCII, it is delivered only once, the child output is hidden, PIE randomizes addresses, full RELRO removes the GOT, and the service only accepts a payload that wins at least 196 out of 200 fresh executions.

There is no place to put a pointer after the format string, no leak to read it back, and no second request to use it. The exploit has to build the one pointer it needs out of values already on the stack.

> **Idea:** use `%hn` to turn a stack-derived pointer into the address where `printf` will return, then use `%hhn` to change only the low byte of that return address from `0xf9` to `0x09`—the low byte of `win`.

## The constraints are the challenge

The vulnerable program accepts a declared length below `0x300`, reads that many bytes into a stack buffer, and passes the buffer directly to `printf`:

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
| One ASCII payload | No raw address can follow the format string. |
| Hidden output | `%p` leaks are useless to the attacker. |
| 196/200 gate | A lucky one-off crash is not a solve. |

`win` is at `base + 0x1209`; the instruction after `call printf` is `base + 0x12f9`. Their high bytes are identical. One byte is enough.

The wrapper also reads the declared length separately from the ASCII line it forwards to the binary. The final payload is 292 ASCII bytes but declares **452** bytes. The declaration makes the C program place its NUL terminator at `buf[451]`, while the format directives remain an ASCII-only string at the front of the buffer.

## Letting the stack point at itself

The format-string counter and positional arguments are the only tools available. The payload first walks through the register-save area and early stack arguments. A carefully chosen output count followed by `%hn` adjusts a pointer already present on the stack, making it point at `printf`'s saved return address.

From there the byte arithmetic is surprisingly clean. System V stack alignment means that return-slot address ends in `8`; write its low byte, use the stack-derived width value fifteen times, and then add `0x89`:

```text
(0x?8 × 16) mod 256 = 0x80
(0x80 + 0x89) mod 256 = 0x09
```

The final `%106$hhn` writes `0x09` through the manufactured pointer. When `printf` returns, execution lands at `win` without ever learning or sending the PIE base.

The payload is intentionally built in named sections rather than pasted as an opaque string:

```python
walk_to_pointer = b"%c" * (5 + 0x37)
forge_return_slot = b"%64914c%*c" + b"%c" * 10 + b"%hn"
normalize_low_byte = b"%c" * 16 + b"%hhn"
shift_nibble = b"%*97$c" * 15
overwrite_return_lsb = b"%137c%106$hhn"
```

The constants come from the stable relative positions of the format arguments and the call-site frame—not from an ASLR guess. [`solve.py`](solve.py) contains the same construction with comments and sends it with the required declared length.

## Reliability is part of the exploit

The wrapper repeats the attack 200 times with fresh process state and accepts only `passed > 195`. The stack relationship is favorable often enough, but not perfectly; accepted local runs included 196, 198, and 199 successes.

I kept a nearby 194/200 rerun below because it is useful evidence, not an embarrassment. It shows why the service's threshold matters: a payload that looks correct in one process can still fail the actual challenge gate. The accepted 196/200 transcript was recorded separately during the same local validation cycle.

![A genuine 194/200 local rerun—the exploit is probabilistic near the service threshold.](images/local-run.png)

## Reproduce it locally

Build the original image and expose its wrapper. The challenge's nsjail configuration requires privileged Docker for this local test.

```sh
docker build -t ictf2025-stillerer-local artifacts
docker run --rm --privileged -p 31337:1337 ictf2025-stillerer-local
```

Then run:

```sh
./solve.py 127.0.0.1 31337
```

The exact handout, runner, source, and binary are retained in [`artifacts/`](artifacts/). The ELF SHA-256 is `ae6a536d09240759fd927e3357ecdd5b2a4c44096d406d76cd0d2db57702a86d`, and the upstream [ImaginaryCTF archive](https://github.com/ImaginaryCTF/ImaginaryCTF-2025-Challenges/tree/main/Pwn/stillerer-printf) is the source of record. The historical public hostname is retired; this write-up makes only a local reproducibility claim.
