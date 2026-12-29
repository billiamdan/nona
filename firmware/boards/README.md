# Boards

One folder per board: its pin map, the drivers for what is soldered on it, the table of what it offers ([nona/descriptor.h](../core/include/nona/descriptor.h), [ADR-0040](../../docs/decisions/0040-how-a-node-describes-itself.md)), and three functions that read a value, write one and do an action ([nona/node.h](../core/include/nona/node.h)). A board folder picks a port; it holds no protocol logic.

| Board | Chip | What makes it useful first | Arrives in |
|---|---|---|---|
| [simulated](simulated/) | None: a program on a computer | Costs nothing, and is always at hand. A temperature that changes slowly, a relay, and three firmwares to try out what a Head makes of them | Exists |
| `m5stack-sticks3` | ESP32-S3 (8 MB flash, 8 MB PSRAM) | Display, button, microphone, speaker, motion sensor, infrared in and out, battery | Phase 1 |
| `m5stack-cardputer-adv` | ESP32-S3 (8 MB flash) | Keyboard, display, and the LoRa cap (SX1262) for the first long-range link | Phase 3 |

None with a chip exists yet. The hardware details are in the [radio and controller notes](../../research_notes/Local%20smart%20home%20stack%20options/radio_mcu_sensors.md), section 4. The power chip of the StickS3 is not in there. What it does, and what the USB port of the stick needs, is in the [trial of the StickS3](../../research_notes/Starts%20of%20the%20StickS3/trial.md).
