# CTF write-ups

Seven post-event CTF write-ups, rebuilt as reproducible technical stories rather than solver dumps. Every directory contains the article, the solver used for local validation, and the handout or source material needed to inspect the challenge.

| Write-up | Event | Category | The idea in one line |
| --- | --- | --- | --- |
| [cascade](cascade/README.md) | ImaginaryCTF 2025 | pwn | Turn one overflow into staged writes, then make the dynamic loader resolve `system`. |
| [stillerer-printf](stillerer-printf/README.md) | ImaginaryCTF 2025 | pwn | Manufacture a pointer to `printf`'s return address using an ASCII-only format string. |
| [certvalidated](ductf-2025-certvalidated/README.md) | DownUnderCTF 2025 | crypto | A certificate validator mistakes a copied signature blob for a trust anchor. |
| [off dah rails m8](ductf-2025-off-dah-rails-m8/README.md) | DownUnderCTF 2025 | web | A failed authentication check becomes Redis SSRF, then unsafe Rails reflection becomes a database oracle. |
| [sodium](ductf-2025-sodium/README.md) | DownUnderCTF 2025 | web | Scheme confusion, request smuggling, and a double format pass line up into one chain. |
| [Puzzle](securinets-2025-puzzle/README.md) | Securinets CTF Quals 2025 | web | A forged editor role and a missing ownership check turn collaboration into administrator access. |
| [Intergalactic Webhook Service](sunshine-2025-intergalactic-webhook-service/README.md) | SunshineCTF 2025 | web | DNS is checked once and resolved again later: a textbook rebinding window. |

## Notes on reproduction

These are retired CTF challenges, reproduced only against supplied handouts or organizer-published source. A few write-ups distinguish deliberately: a downloadable player handout may contain placeholder secrets, while the organizer's later public source uses the event's static flag. The articles say which was used for each capture.

The exploit scripts are explanatory as well as runnable. They target the original local challenge interfaces, not unrelated systems.
