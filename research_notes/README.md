# Research notes

Dense, sourced notes behind the reports in [reports/](../reports/). Each folder belongs to one research round. Notes record what was found on the day; they are evidence, not decisions. Decisions are in [docs/decisions/](../docs/decisions/README.md).

| Folder | Date | What it covers | Report |
|---|---|---|---|
| [Starts of the StickS3/](Starts%20of%20the%20StickS3/) | 29 December 2026 | What can silence the StickS3, and what brings it back. What its power chip does, what a restart costs, and what a program at the other end of the USB cable has to know. What the random numbers of a start look like. With the last version of the program behind the numbers | None. It says what the firmware has to deal with (open questions 44 and 65 [on the list](../docs/open-questions.md#to-find-out)) |
| [Elliptic curves in December 2026/](Elliptic%20curves%20in%20December%202026/) | 27 December 2026 | What is known about 256-bit curves, where Nona relies on P-256, and what the ways out cost | None. The conclusions are in [ADR-0049](../docs/decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md) |
| [Session layer on the ESP32-S3/](Session%20layer%20on%20the%20ESP32-S3/) | 27 December 2026 | Spike S1: what the handshake, ML-KEM-768 and protected messages cost on the StickS3 in time, memory and flash, with the raw output. Whether lakers and libedhoc understand each other. The fuses of the board | None. The conclusions are in [ADR-0043](../docs/decisions/0043-limits-of-the-session-profiles.md) |
| [Own protocol libraries and post-quantum/](Own%20protocol%20libraries%20and%20post-quantum/) | 22 December 2026 | An audit of the EDHOC, OSCORE and CoAP libraries; post-quantum standards, sizes and deadlines; the script behind the sizes | None. The conclusions are in [ADR-0026](../docs/decisions/0026-own-protocol-libraries.md) to [ADR-0028](../docs/decisions/0028-two-signatures-on-long-lived-records.md) |
| [Secure perimeter protocol and stack options/](Secure%20perimeter%20protocol%20and%20stack%20options/) | 12 December 2026 | Trust models, secure channels, links, firmware foundations, policy, coordination between Heads, connectivity between sites | [Borrow the parts, design the perimeter](../reports/Secure%20perimeter%20protocol%20and%20stack%20options.md) |
| [Local smart home stack options/](Local%20smart%20home%20stack%20options/) | November 2026 | Background from the earlier single-apartment design: platforms, radios and controllers, local models, speech, remote access | Removed with the old design |

## How to read them after the restart

- The December report was written before the owner's last two choices. It recommends Noise first and a Rust node core. The owner chose the IETF stack ([ADR-0014](../docs/decisions/0014-protocol-strategy.md)) and C firmware ([ADR-0015](../docs/decisions/0015-rust-head-c-firmware.md)). Where the report and a decision record disagree, the record wins. The report's evidence stands.
- Five November notes were kept because the December notes and report cite them. They describe a design that no longer exists (a Python hub on an MQTT bus with ESPHome nodes), so read them for facts about hardware, models and speech, not for architecture. The sixth note (actuators and a shopping list) and the November report were removed in the restart ([ADR-0002](../docs/decisions/0002-restart-as-a-perimeter-project.md)).
