# Does the StickS3 start reliably?

**Date:** 29 December 2026, the last runs in the night after it. On 27 December the StickS3 fell silent once when a program was to start, and a press on its power button brought it back. Resets over USB had not helped, and nobody noted whether the cable was pulled out. This is the first part of step 1 of [Phase 1](../../docs/roadmap.md#phase-1-the-first-real-node): a trial that looks for the reason before Nona's firmware is built on the board. The other part, the fuses of another board (spike S6), is still open. The program behind the trial is in [program/](program/). It has no key, no radio and no cipher, and is no part of the firmware.

## In short

- **The program came up after every restart,** 2,700 times in two counts. Half of them were with the setting that the third point is about, and half without it.
- **What can die is the USB port.** Then the stick looks dead from the computer, and the program runs on.
- **The port dies because of a setting of ESP-IDF that is on by default.** With it the program switches the main clock of the chip off and on again at each start, to calibrate it a second time. The USB port needs this clock. The port was dead after 24 of 1,350 restarts with this setting, and after none of 1,350 without it. This is probably what happened on 27 December, too, but that cannot be proven any more.
- **The program can bring the port back by itself.** It takes the pull-up off one of the two data lines for a millisecond. For the computer that is a cable that was pulled out and put in again.
- **The power chip of the board brings back a chip that stands still.** Its watchdog cuts the supply for half a second if nobody has fed it in time. It does not notice a dead port: a program that runs on goes on feeding it. In the first rounds of the trial the computer did the feeding, over that same port, so there it brought back 20 dead ports as well.
- **A restart through the power chip is a real loss of power.** Nothing stays in the memory, and work on the flash can be torn apart.
- **A write that is broken off leaves half a program,** and the stick then starts again and again, probably until its battery is empty. Writing once more is enough.
- **On macOS opening the port does not restart the stick.** What restarts it is the control line RTS without the other one, DTR, even for a moment.
- **Lines of 9,000 characters arrive whole,** if the program reads all the time or has a buffer for the whole line. Otherwise characters are lost, and neither side hears of it.

## How it was done

| | |
|---|---|
| Board | M5Stack StickS3 with an ESP32-S3-PICO-1, revision 0.2, and the power chip M5PM1 ([manual](https://github.com/m5stack/M5PM1), version 1.9) |
| Computer | One Mac with Apple silicon and macOS 27.2.1, the stick on a cable at one of its own ports |
| Built with | ESP-IDF v6.1.1 (commit `051e4c4e`), with the settings of [firmware/measure](../../firmware/measure/), the program that fell silent on 27 December, but for a smaller stack and another division of the flash |
| Two images | They differ only in `CONFIG_ESP_SYSTEM_BBPLL_RECALIB`: on, as it comes, or off |

- **The stick keeps the account.** The program counts its starts in the flash. For each one it notes the reason of the reset, how much of the memory is as before, and its first random bytes. If `trial.py` has told it to, it also notes when no signal comes from the computer any more, what it tries then, and what helps. So the log tells what happened while nobody could reach the stick. After a restart through the power chip it has forgotten that order. There a dead port would show only at the computer, because no answer comes. Every start in which the port died took about 3 milliseconds longer than the others of its kind until the program began, in both counts and without an exception. So the port was dead before that.
- **No program that went on the stick writes a fuse, as far as a script can see.** Before a new build was sent, [fuses.py](program/fuses.py) looked at both images and both boot loaders: whether they use a function that writes fuses, and whether they store anything into the registers for that. It would not see an address that is computed only while the program runs. After the trial it learned three more functions of the ROM, and all six builds were looked at again, with the same result.
- **Another instance of the AI assistant that works on Nona read the program twice and found mistakes in the counting.** In the first count two dead ports had been missed: the stick had answered only after 4.7 seconds, and its port had gone and come back. They are in the numbers here. The second count was made after these corrections. One more gap was closed while it ran, and the log of the stick shows that nothing had been missed through it.
- **The second count was interrupted for 19 hours,** because the cable was pulled out (see [below](#a-write-that-is-broken-off)). The write that ran at that moment is not counted.

## The starts

How often the port was dead after a restart. Each count has the same number of restarts with and without the second calibration.

| Restarted by | First count, with | First count, without | Second count, with | Second count, without |
|---|---|---|---|---|
| `esp_restart` | 3 of 100 | 0 of 100 | 0 of 100 | 0 of 100 |
| A reset of the digital part, by the program | 10 of 200 | 0 of 200 | 3 of 200 | 0 of 200 |
| A reset over USB | 0 of 100 | 0 of 100 | 2 of 100 | 0 of 100 |
| The power chip | 0 of 150 | 0 of 150 | 0 of 150 | 0 of 150 |
| After writing | 4 of 125 | 0 of 125 | 2 of 125 | 0 of 125 |
| **Together** | **17 of 675** | **0 of 675** | **7 of 675** | **0 of 675** |

- **The ways cannot be compared with each other.** The numbers change too much from count to count for that. Another count, between these two, was broken off, because two programs had got in each other's way at the port. It had 293 restarts, all with the setting. The port died after 7 of 100 by `esp_restart`, before the two programs met, and after 8 of 193 of the digital part. They are not in the table.
- **After a restart through the power chip the port was never dead.** The computer notices that the stick was gone and begins anew.
- **The program ran 0.09 seconds after the restart,** also when the port was dead, and 0.61 seconds after the command to the power chip.
- "After writing" is the way of 27 December: write the program, reset, open the port. The port was opened as on that day, and that is a second reset, so a write makes two starts. The two images took turns, so each time another program had just been written.

### A write that is broken off

After 1,264 of the 1,350 restarts of the second count the cable was pulled out, about a second after the next write had begun. So the stick had half a program. That was not planned, and it happened once.

- **The boot loader notices it,** gives up and starts again, 16 times a second. The stick does not get out of that by itself, and a restart through the power chip leads to the same place. By the [manual](https://github.com/m5stack/M5PM1) of the power chip two clicks on the power button switch the stick off, which saves the battery. That was not tried.
- **It seems to have gone on with that until its battery was empty.** The cable was back 19 hours later. Some minutes after that the battery, which was being charged again, had only 3.53 volts, and the power chip had lost its settings, its watchdog among them. So for a while it had had no power at all.
- **The port was alive,** and the next write worked at once, without a hand at the stick.

For updates over the air it is proposed that a node keeps the old program until the new one has proven itself ([ADR-0023](../../docs/decisions/0023-firmware-update.md)). Over the cable there is no such net.

## Why the port dies

At the start of every program ESP-IDF calls `recalib_bbpll` ([clk.c](https://github.com/espressif/esp-idf/blob/v6.1.1/components/esp_system/port/soc/esp32s3/clk.c)). It switches the main clock off and on again and calibrates it, because boot loaders before v5.2 did that badly. The help text of the setting says to switch it off with a newer boot loader. A comment in the code says that the clock is left alone after a restart of the processor alone, so that the USB port does not lose its connection. So Espressif knows this danger. But by then the boot loader has put the processor back on this clock, and the calibration comes after such a restart as well: the port also died after `esp_restart`, which is one. The ESP32-C6 and H2 have such a port as well and the same setting, and it is on there, too.

- **The calibration alone is enough.** A program that was running did nothing else, without any reset. In 1,700 calibrations, five in a row each time, the port died 55 times. Three more times it vanished and came back by itself within about a second.
- **Resets alone do no harm.** With the image without the setting, 12,000 quick resets over USB, each about a tenth of a second after the one before, never killed the port. With the setting it died 13 times in 372 such starts. These come from 500 resets, sent in batches: once the port is dead, the rest of its batch does not arrive.
- **Earlier rounds with older versions of the program point the same way:** 52 dead ports in 1,915 calibrations, and 32 in 5,325 quick resets with the setting. Most of these resets came before the program had begun, so only about 1,250 of them led to a start. Without the setting there was none in 600, and all of these reached the program.
- **What the program saw** when the port was dead: the processor ran at 240 MHz, so the clock was back. But the signal that the computer sends every millisecond did not arrive any more.
- **What the Mac saw:** every request ended with a "transaction error". The port was still in the list of devices, but its descriptor could not be read. These last two things were the same on 27 December. The messages of the Mac were not looked at on that day.
- **Espressif's documentation warns of something like it for [light sleep](https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-guides/usb-serial-jtag-console.html#light-sleep),** in which the clock of the port stands still, too. The pull-up stays on, so the computer may not look for the stick again, and then somebody has to pull out the cable. So a node that sleeps lightly can lose the port as well.

**Others have seen the same.** A [report to Espressif](https://github.com/espressif/esp-idf/issues/18996) of August 2026 describes it on six boards of four designs with this chip, after about 2 to 5 % of the resets. Its author brings the port back in much the same way as the program [here](#what-brings-the-port-back). In November somebody there found `recalib_bbpll` behind it: with the setting 2 of 119 restarts lost the port, without it none of 300. In December somebody else had 3 of 46 with the setting and none of 120 without it, on v6.1.1. All of them had a Mac. By 29 December Espressif had not answered there.

Which of the two ends makes the mistake is not settled. It cannot be proven any more that the silence of 27 December was this one. But that program had the setting on, the silence came at the same moment of the start, and everything that could be seen was the same.

## What brings the port back

In these 1,700 calibrations the port died 55 times. Three seconds later the program tried one thing, and if the port was still dead after three more seconds, it unplugged itself.

| What the program tried first | Dead ports | How often that helped |
|---|---|---|
| Unplug itself for a moment | 13 | 13 |
| Reset the USB part of the chip | 9 | 0 |
| Calibrate the clock once more | 14 | 0 |
| Reset the digital part of the chip | 9 | 0 |
| `esp_restart` | 10 | 0 |

"Unplugged" means that the program takes the pull-up off the line D+ for a moment (`unplug` in [trial.c](program/main/trial.c)). The Mac then notes "hardware connection lost" and finds the stick anew.

- **It helped each time at the first try,** 55 times in all. It also brought back the 24 dead ports of the two counts, once only at the second try (see below). It made no difference whether it took 1, 3, 10, 30, 100 or 300 milliseconds.
- **The sign for the program** is that the signal of the computer stays away: `usb_serial_jtag_is_connected()`. Here it was right every time, but the author of the [report to Espressif](https://github.com/espressif/esp-idf/issues/18996) calls it unreliable and looks at whether the computer still takes what the chip sends. The signal comes also while no program on the computer has the port open: for a minute nobody had it open, and the stick did not unplug itself.
- **A firmware should not do it again and again without a pause.** The signal also stops when the computer puts the bus or only this port to sleep (USB 2.0, sections 7.1.7.6.1 and 7.1.7.6.2), and it can do that while it is awake itself. Without a computer there is none.
- **It can restart the chip.** Five times in the two counts the computer had asked for a reset just before the port died, and could not take that back any more. In one of these cases the unplugging, for 1 millisecond, also restarted the chip. The port was dead in the new start as well, and a second one of 10 milliseconds was needed. Why only then is not known.
- **By hand** it should be enough to pull out the cable and put it in again. In the [report to Espressif](https://github.com/espressif/esp-idf/issues/18996) that brought the port back, and so did a reset of the USB port by the computer. Neither was tried here.

## The power chip

The M5PM1 is a small controller of its own. It switches the supply of the ESP32-S3 and of nearly everything else on the board, and it has power as long as the battery or the cable gives any. By the [schematic](https://docs.m5stack.com/en/core/StickS3) it has no line to the reset pin of the ESP32-S3. The two talk over I2C. The program here can write only to its registers for the watchdog, for the restart, and for the pin that feeds the display (`power_write` in [trial.c](program/main/trial.c)). By the manual others can lock the way into the download mode, or switch the supply off until somebody presses the button. Also by the manual, a restart through this chip sets the pin of the display back. Then the display stays dark until a program sets the pin again. The display was not used in this trial.

| Question | Answer |
|---|---|
| Which version is it? | Hardware 5, firmware 0x4F. That is the letter O. The manual knows the versions 1 to 6 and S, so it need not be right for this one. By the manual the watchdog is off at first only since version 5, so on an older stick it can be on from the beginning |
| What do its registers say? | Watchdog off, sleep off, supply and buttons as by default. Without a cable it switches the stick off when the battery is down to 2.5 V, also as by default. One thing was not as in the manual: the interrupt line of the motion sensor was allowed to wake the board |
| How long does it keep its settings? | As long as the battery or the cable gives power. After the battery had been empty, the watchdog that had been set was off, and the line of the motion sensor was not allowed to wake the board any more |
| Does it switch the stick off by itself? | Not on the cable. For two hours the program left the power chip alone, after it had switched the watchdog off at the beginning. The computer asked the program something every 10 seconds, and all 720 answers came from the same start. And before the trial the clock of the ESP32-S3, which starts at 0 after a loss of power, had been running for 34.6 hours, since the press on the button on 27 December. Nobody had talked to the power chip in all that time |
| Does its watchdog bring back a chip that stands still? | Yes. With 5 seconds set, the program ran again after 6.0 to 6.5 seconds, 10 of 10 times. The chip stood still with all interrupts off, or its main clock was off as well, or it lay in deep sleep with nothing to wake it. The watchdogs inside the chip were off, as in the program of 27 December. On the battery it works as well: the cable was out for five and a half minutes, with 20 seconds set, and the stick was started again 14 times. The first time the chip had stood still, and after that nobody fed the watchdog |
| What is with the watchdog after it has struck? | It stays on, with the same time. With 5 seconds set and nobody to feed it, the program was started again every 6.5 seconds. A reset of the ESP32-S3 or a new program does not switch it off either. With 2 seconds set, a tool that read the flash was cut off in the middle |
| Does a restart through it cut the supply? | Yes. In each of the 600 restarts the ESP32-S3 reported "power on", its own clock began at 0, and of the 40,960 bits that were looked at in the memory about half were as before, which is chance. After each of the 2,100 other restarts in the two counts it was all of them |
| How fast is that? | The program goes on for about a millisecond after the command. 20 of 20 times it still wrote 11 to 15 words into the flash. Then the voltage is too low, by the manual for half a second. The next program runs 0.61 seconds after the command |
| Is work on the flash torn apart? | Yes. The watchdog cut the supply while the program erased and wrote 64 KB without a pause. 6 of 20 times there were torn pages afterwards, with bytes that were neither as written nor as erased. Three times it was a single page, where the writing was cut off. Three times the erasing was cut off, and 46, 187 and all 256 pages had bits at 0 that are 1 in both states. An erase that began right after the command for a restart was torn 10 of 10 times. A reset over USB at such moments tore nothing, 0 of 20, because the flash keeps its power. But it can leave a page that is filled only in part, because the program does not get any further |

## The port

What a program on a computer that talks to the stick over the cable has to know. All of this was tried on macOS only. By its [source](https://github.com/torvalds/linux/blob/master/drivers/usb/class/cdc-acm.c) Linux raises both control lines (DTR and RTS) as well when a port is opened, but there a port is not "raw" at first: it waits for whole lines and sends back what it hears.

- **Opening the port does not restart the stick.** 100 openings in each of five ways, no restart: a plain open, `stty` beside it, `stty` on the open file, and pyserial with and without a lock. macOS raises both control lines, DTR and RTS, each time a port is opened, and that is harmless.
- **RTS without DTR is the reset.** Whoever lowers DTR first and RTS second sends it. pyserial does that if both are set to "off" before opening: 100 restarts in 100 openings. The program that listened on 27 December did it, and nobody knew. DTR without RTS is a mark: by Espressif's reference manual the next reset then leads into the download mode, and the program does not start.
- **The reset is a pulse.** The computer cannot hold the chip in reset over USB. With RTS left on, the program ran 0.09 seconds later.
- **What stays and what goes:** after `esp_restart` and after a reset over USB the port stays open. After a restart through the power chip, or if the program unplugs itself, it vanishes, and whoever had it open has to open it again.
- **Settings do not outlive the closing.** Whatever `stty` had set, the port was "raw" when it was opened anew: it hands on each character at once and does not wait for whole lines. So `stty` has to work on the file that is open already.
- **A lock works:** with `TIOCEXCL` a second program gets "Resource busy", unless it runs as root. The lock of pyserial is another one, and keeps out only programs that ask for it as well.
- **The name of the port belongs to the socket of the computer.** Another board in the same socket can get the same name. So a program that writes or erases looks at the serial number first. `trial.py` does that before it writes, if `TRIAL_BOARD` is set.
- **Foreign text arrives at a start:** 53 lines from the ROM, the boot loader and ESP-IDF itself, about 2,600 bytes, before the first line of the program's own. They begin with `ESP-ROM:esp32s3-20210327`. After a restart through the power chip they do not arrive, because the computer finds the port too late. At most a last word from before the cut gets through: `E BOD: Brownout detector was triggered`.

**Lines of 9,000 characters to the stick,** each checked there:

| Receive buffer | The program reads all the time | It is busy for 0.2 seconds when a line has begun |
|---|---|---|
| 16 KB | 100 of 100 whole | 10 of 10 whole |
| 4 KB | 100 of 100 | **0 of 10** |
| 1 KB | 100 of 100 | not tried |
| 256 bytes, as by default | 100 of 100 | **0 of 10** |

A line to the stick took 20 milliseconds, and one from it 12. Of those, too, 100 of 100 arrived whole.

The characters arrive at 450 KB in a second or more, so 256 bytes, which is what ESP-IDF takes by default, are full after half a millisecond. The port itself would make the computer wait until there is room. But the driver takes out every packet and throws away what does not fit, and [its code](https://github.com/espressif/esp-idf/blob/v6.1.1/components/esp_driver_usb_serial_jtag/src/usb_serial_jtag.c) does not look at that. The end of the line is lost with the rest, so the next line then hangs on to this one. A node that is busy for about a tenth of a second, as in a handshake ([measurements](../Session%20layer%20on%20the%20ESP32-S3/measurements.md)), does not read meanwhile.

## Random numbers

At each start the program drew 64 bytes twice: once with the source on that Espressif's [documentation](https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-reference/system/random.html) asks for (`bootloader_random_enable`), and once without it. Every second start began with the one, the others with the other. "Without" is not without everything. By the same documentation a second source, an oscillator of the chip, is always on. And the boot loader has the first one on at each start, and switches it off shortly before the program begins. The starts of the table come from the first two logs of the stick (the log was erased in between), the quick ones included. Nine entries that a reset had cut off are left out, and so are the last 79 starts of the second log, which came after the table was made.

| 10,150 starts, 64 bytes each | Ones | The bit that leans most to one side, in standard deviations. About 3 is usual for the worst of 512 | Pieces of 4 bytes that came twice. 3 are to be expected |
|---|---|---|---|
| With the source | 50.00 % | 2.9 | 4 |
| Without it | 50.02 % | 3.2 | 3 |
| For comparison: computed from a running number | 50.00 % | 2.8 | 0 |

No two starts had the same 64 bytes. In the first 5,415 starts one bit stood out without the source, with 4.2 standard deviations. Before any more data was looked at, it was written down that this same bit would decide. In the other 4,735 starts it leaned to the other side by 0.9, so it was chance. If only those starts are counted in which the bytes without the source were drawn first (5,076), another bit stood out by 4.2, and it leaned to the same side in both parts. So 8,000 more starts were made. Before that it was written down that the lean is real only if this bit leans to the same side again, by 2 or more. In the 4,000 new starts of that kind it leaned to the other side by 0.3, so it was chance as well. The 8,000 are not in the table.

**This test finds only crude faults,** such as the same numbers at each start or a bit that never changes. It cannot show that nobody could have foreseen the bytes. The last row makes that plain: these bytes follow from nothing but a running number, and they pass as well. By that documentation, short pieces from a chip that is restarted all the time also passed a large test without the source. Yet it promises true random numbers only while the source or the radio is on. So this trial does not answer [open question 44](../../docs/open-questions.md#to-find-out). The proposal is that a node draws its seed while the source is on.

## What this trial does not show

- **Another computer, another cable or another stick.** Others have seen it on other boards with this chip, but all of them had a Mac ([report](https://github.com/espressif/esp-idf/issues/18996)). With Linux or Windows the port may die more often, less often or never. The ways to open the port were tried on macOS only, too.
- **That the port never dies without the second calibration.** It did not in 13,300 starts in which it could have: the 12,000 quick ones, and 1,300 in the two counts. A restart after writing counts as two there, and those through the power chip are left out. So it is rarer than about 0.23 in 1,000, with a certainty of 95 %.
- **A start with the radio on.** The radio library of ESP-IDF writes to the registers of the same clock when Wi-Fi begins, so this has to be counted again with it. The setting `CONFIG_ESP_PHY_ENABLE_USB` has to stay on, as it is by default. Without it Wi-Fi switches the USB port off.
- **What a node does meanwhile.** That it would go on working over Wi-Fi is to be expected, and was not tried. In the [report](https://github.com/espressif/esp-idf/issues/18996) a program with a dead port went on answering over Bluetooth.
- **Weeks of running,** and a stick that is cold or hot.

## To do it again

[program/](program/) is a project for ESP-IDF v6.1.1, and its `trial.py` runs only on macOS. **It replaces what is on the board,** so look at the port first: nothing checks before the erasing whether it is the right board. And it uses 3 MB of the flash from 0x200000 on for its log. That area has to be erased first, and again before it is full. It has room for 8,192 starts. After that the stick cannot count any more. `starts`, `storm`, `last_words` and `tears` then stop and say so, and the other tests do not notice it. `trial.py save` copies the log before.

```bash
. <ESP-IDF>/export.sh
export TRIAL_PORT=<PORT>
cd program
idf.py -B build/on -DSDKCONFIG=build/on/sdkconfig -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;second-calibration-on" build
idf.py -B build/off -DSDKCONFIG=build/off/sdkconfig -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;second-calibration-off" build
python fuses.py xtensa-esp32s3-elf- build/on build/off
esptool --chip esp32s3 -p $TRIAL_PORT erase-region 0x200000 0x300000
export TRIAL_BOARD=$(python trial.py board)
python trial.py write on
caffeinate -i python trial.py starts system 100
```

`python trial.py` without anything else lists all tests. Each test that uses the watchdog of the power chip switches it off when it ends. If one did not come to its end, switch it off by hand before anything else is written: `python trial.py ask "watch 0"`. The answer `watch 1 0` says that it is off. Otherwise it stays on, also for the next program, and can cut a write in the middle.

- **`write` prints the first answer of the stick.** If it prints `None`, the port has probably died at this very start. Pull out the cable and put it in again, or press the power button once. The program unplugs itself only after a test has told it to.
- **`caffeinate` keeps the computer awake.** While it sleeps it sends no signal, and the program takes that for a dead port.
- **These runs made the numbers:** `starts` with `self 100`, `system 200`, `usb 100` and `power 150` for each image, and `starts write 250`. With the image `on`: `calibrations 100 5 1`, `calibrations 60 5` with 2, 3, 4 and 5, and `storm 500 100 110`. With the image `off`: `storm` with `1000 100 110`, `3000 100 110` and twice `4000 100 110`, `idle 60`, `rescue` with `0 5`, `1 5` and `2 5`, `again 5`, `last_words 10` twice, `tears 20`, `tears 10 control`, `ports 100`, `lines 100 9000`, `foreign 3` and `quiet 7200`. Take `off` for these, because with `on` a port can die where nothing brings it back. For the battery: `ask "battery"`, pull out the cable for some minutes, and `ask "watch 0"` when it is back. `save` reads the log, and `randomness.py` makes the table of the random numbers from it.

The last round comes from the program as it was at the end: 86 of the 2,700 restarts, the 1,700 calibrations, the first 4,000 of the 12,000 quick resets without the setting and the 500 with it, the two quiet hours, and most of the short tests. Older versions made the other 2,614 restarts, the first 5,415 starts for the random numbers, 6 of the 10 trials with a watchdog of 5 seconds, the erasing right after the command, 10 of the 20 resets over USB that tore nothing, and single observations such as the 34.6 hours. The older versions and the raw results are not in the repository.

After the trial `trial.py` was corrected in some places, mainly in how it counts a silence and in how it guards the port. None of that changes a number here. The corrected one has run at the stick since: each test once and short, and then the last 8,000 quick resets. After that `lines`, `ask` and `board` were corrected once more, and these three have run at the stick again.
