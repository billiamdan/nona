# Boards

One folder per board: its pin map, the drivers for what is soldered on it, and the capability descriptor the node announces ([ADR-0018](../../docs/decisions/0018-capability-descriptors.md)). A board folder picks a port; it holds no protocol logic.

| Board | Chip | What makes it useful first | Arrives in |
|---|---|---|---|
| `m5stack-sticks3` | ESP32-S3 (8 MB flash, 8 MB PSRAM) | Display, button, microphone, speaker, motion sensor, infrared in and out, battery | Phase 1 |
| `m5stack-cardputer-adv` | ESP32-S3 (8 MB flash) | Keyboard, display, and the LoRa cap (SX1262) for the first long-range link | Phase 3 |

None exists yet. The hardware details are in the [radio and controller notes](../../research_notes/Local%20smart%20home%20stack%20options/radio_mcu_sensors.md), section 4.
