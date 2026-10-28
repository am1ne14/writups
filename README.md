# CTF write-ups

Seven post-event CTF write-ups explaining how the supplied solutions work. Each directory contains an article, a solver, a screenshot of an earlier local run, and challenge files or source archives. The articles distinguish what the code and captures show from results that were reported without a saved transcript.

| Write-up | Event | Category | The idea in one line |
| --- | --- | --- | --- |
| [cascade](cascade/README.md) | ImaginaryCTF 2025 | pwn | Turn one overflow into staged writes, then make the dynamic loader resolve `system`. |
| [stillerer-printf](stillerer-printf/README.md) | ImaginaryCTF 2025 | pwn | Manufacture a pointer to `printf`'s return address using an ASCII-only format string. |
| [certvalidated](ductf-2025-certvalidated/README.md) | DownUnderCTF 2025 | crypto | Copy a trusted certificate's signature bytes to make the validator trust a different key. |
| [off dah rails m8](ductf-2025-off-dah-rails-m8/README.md) | DownUnderCTF 2025 | web | Make the gateway create a Redis login, then use Rails to leak database credentials and read the flag through query delays. |
| [sodium](ductf-2025-sodium/README.md) | DownUnderCTF 2025 | web | Scheme confusion, request smuggling, and a double format pass line up into one chain. |
| [Puzzle](securinets-2025-puzzle/README.md) | Securinets CTF Quals 2025 | web | A forged editor role and a missing ownership check turn collaboration into administrator access. |
| [Intergalactic Webhook Service](sunshine-2025-intergalactic-webhook-service/README.md) | SunshineCTF 2025 | web | Change the DNS answer after two validation checks so the webhook connects to an internal flag service. |

## Notes on reproduction

The recorded runs use local challenge environments. Player handouts sometimes contain placeholder secrets while the organizer's later public source contains the event configuration. The articles identify which configuration appears in each capture and where an unchanged solver depends on it.

Two evidence gaps matter for reproduction: the included stillerer-printf capture falls below its acceptance threshold, and sodium's reported Docker build derivative is absent. Their articles explain these limits. The review checks source, payloads, and existing captures; it does not claim a fresh end-to-end run of every exploit.

The exploit scripts are explanatory as well as runnable. They target the original local challenge interfaces, not unrelated systems.
