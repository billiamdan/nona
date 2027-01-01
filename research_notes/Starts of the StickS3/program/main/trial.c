/* SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * A program that is there to be restarted: the trial of an M5Stack StickS3 before Nona's firmware is built on it.
 * No key, no radio, no cipher, and no part of the firmware. The computer at the cable (trial.py) says what happens. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "bootloader_random.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "driver/usb_serial_jtag.h"
#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_st7789.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_rom_crc.h"
#include "esp_rom_sys.h"
#include "esp_rtc_time.h"
#include "esp_sleep.h"
#include "esp_system.h"
#include "esp_private/periph_ctrl.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/usb_serial_jtag_ll.h"
#include "sdkconfig.h"
#include "soc/rtc.h"

/* The log in the flash. It survives everything, also a loss of power. */
enum {
    STARTS = 0, STARTS_SIZE = 0x200000,
    BEATS = 0x200000, BEATS_SIZE = 0x80000,
    SCRATCH = 0x280000, SCRATCH_SIZE = 0x10000,
    LOOKS = 0x290000, LOOKS_SIZE = 0x40000,
};
#define MAGIC 0x31415A54u

typedef struct { /* one for each start */
    uint32_t magic, number;
    uint32_t rtc_ms;             /* how long the chip's own clock has been running. A cut in the supply sets it to 0 */
    uint16_t boot_ms;            /* from the reset to this program */
    uint16_t kept_rtc, kept_ram; /* how many of 10,000 bits are still as the last start left them */
    uint8_t image;               /* 1: the main clock is calibrated a second time at the start */
    uint8_t reason;              /* of the reset, as the ROM knows it */
    uint8_t with_first;          /* which random bytes were drawn first */
    uint8_t spare[3];
    uint8_t without[64];         /* random bytes as they come, the radio is off */
    uint8_t with[64];            /* random bytes with the source on that the documentation asks for */
    uint8_t rest[100];
    uint32_t check;
} entry;
_Static_assert(sizeof(entry) == 256, "one page of the flash");

typedef struct { uint32_t number, seconds, commands, check; } beat; /* every five seconds: the program is alive */

typedef struct { /* what the program sees when nobody can reach it, what it tries, and when the port is back */
    uint32_t number, seconds;
    uint32_t cure, unplug_ms; /* cure 100: the signal is back, and unplug_ms says after how many tries */
    uint32_t cycles; /* of the processor in a millisecond of the crystal */
    uint32_t frames; /* start-of-frame signals of the computer in 100 ms */
    uint32_t registers[27];
    uint32_t rest[30], check;
} look;
_Static_assert(sizeof(look) == 256, "one page of the flash");

static const esp_partition_t *part;
static entry now;
static uint32_t commands, next_beat, power_failures;

static uint32_t first_free(uint32_t at, uint32_t size, uint32_t step)
{
    uint32_t low = 0, high = size / step;
    while (low < high) {
        const uint32_t middle = (low + high) / 2;
        uint32_t word = 0;
        esp_partition_read(part, at + middle * step, &word, sizeof word);
        if (word == UINT32_MAX) high = middle; else low = middle + 1;
    }
    return low;
}

static const uint32_t looked_at[27] = {
    0x60038004, 0x60038008, 0x60038010, 0x60038018, 0x6003801C, 0x60038020, 0x60038024, 0x60038028, 0x6003802C, 0x60038030, /* the USB part */
    0x60038034, 0x60038038, 0x6003803C, 0x60038040, 0x60038044, 0x60038048,
    0x600C0010, 0x600C0018, 0x600C001C, 0x600C0020, 0x600C0024, 0x600C0060, /* clocks and resets of the digital part */
    0x60008000, 0x60008038, 0x60008120, 0x6000E040, 0x6000E044};            /* the main clock and its analog part */

static void look_at(look *l)
{
    for (int i = 0; i < 27; i++) l->registers[i] = REG_READ(looked_at[i]);
    const int64_t begin = esp_timer_get_time();
    const uint32_t cycles = esp_cpu_get_cycle_count();
    while (esp_timer_get_time() < begin + 10000) {}
    l->cycles = (esp_cpu_get_cycle_count() - cycles) / 10;
    l->frames = 0;
    for (uint32_t was = REG_READ(0x60038024), i = 0; i < 1000; i++) {
        const uint32_t is = REG_READ(0x60038024);
        l->frames += is != was;
        was = is;
        esp_rom_delay_us(100);
    }
}

static uint32_t uptime_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }

static void say(const char *form, ...)
{
    static char text[1200];
    va_list list;
    va_start(list, form);
    const int n = vsnprintf(text, sizeof text, form, list);
    va_end(list);
    usb_serial_jtag_write_bytes(text, n < (int)sizeof text ? n : (int)sizeof text - 1, pdMS_TO_TICKS(200));
}

/* What stays in the memory through a restart. The pattern is always the same, half of its bits are ones. */
RTC_NOINIT_ATTR static uint32_t kept_rtc[256];
__NOINIT_ATTR static uint32_t kept_ram[1024];

static uint32_t follow(uint32_t x) { x ^= x << 13; x ^= x >> 17; return x ^ x << 5; }

static uint16_t compare_and_set(uint32_t *words, uint32_t count)
{
    uint32_t same = 0, x = 0x2545F491;
    for (uint32_t i = 0; i < count; i++) {
        x = follow(x);
        same += 32 - __builtin_popcount(words[i] ^ x);
        words[i] = x;
    }
    return (uint16_t)(same * 10000ull / (32 * count));
}

/* The power chip M5PM1. Nothing here talks to it unless the computer asks. */
static i2c_master_dev_handle_t power;

static void power_open(void)
{
    if (power != NULL) return;
    i2c_master_bus_handle_t bus;
    const i2c_master_bus_config_t b = {.i2c_port = -1, .sda_io_num = 47, .scl_io_num = 48, .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7};
    ESP_ERROR_CHECK(i2c_new_master_bus(&b, &bus));
    const i2c_device_config_t d = {.dev_addr_length = I2C_ADDR_BIT_LEN_7, .device_address = 0x6E, .scl_speed_hz = 100000};
    ESP_ERROR_CHECK(i2c_master_bus_add_device(bus, &d, &power));
}

static int power_read(uint8_t reg)
{
    power_open();
    for (int i = 0; i < 5; i++) {
        uint8_t value;
        if (i2c_master_transmit_receive(power, &reg, 1, &value, 1, 50) == ESP_OK) return value;
        power_failures++;
        vTaskDelay(1);
    }
    return -1;
}

static bool power_write(uint8_t reg, uint8_t value)
{
    /* Only the watchdog, the restart, and the pin that feeds the display. Other registers can lock the download mode
     * or switch the supply off until somebody presses the button. */
    const bool allowed = reg == 0x0A || (reg == 0x0B && value == 0xA5) || (reg == 0x0C && value == 0xA2)
                         || reg == 0x10 || reg == 0x11 || reg == 0x13 || reg == 0x16;
    power_open();
    for (int i = 0; allowed && i < 5; i++) {
        if (i2c_master_transmit(power, (const uint8_t[]){reg, value}, 2, 50) == ESP_OK) return true;
        power_failures++;
        vTaskDelay(1);
    }
    return false;
}

/* Sets some bits of a register and leaves the others. A register that cannot be read is not written. */
static bool power_change(uint8_t reg, uint8_t clear, uint8_t set)
{
    const int value = power_read(reg);
    return value >= 0 && power_write(reg, (uint8_t)((value & ~clear) | set));
}

/* The display. Its supply stays on when only the ESP32-S3 is reset, and so does this mark. */
RTC_NOINIT_ATTR static uint32_t display_has_power;
static esp_lcd_panel_handle_t panel;
static DMA_ATTR uint16_t black[135], white[135];

static void box(int x, int y, int w, int h, const uint16_t *colour)
{
    for (int i = 0; i < h; i++) esp_lcd_panel_draw_bitmap(panel, x, y + i, x + w, y + i + 1, colour);
}

static void show_number(int y, uint32_t n)
{
    static const uint8_t bars[10] = {0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f};
    static const uint8_t place[7][4] = {{3, 0, 14, 3}, {17, 3, 3, 14}, {17, 20, 3, 14}, {3, 34, 14, 3}, {0, 20, 3, 14}, {0, 3, 3, 14}, {3, 17, 14, 3}};
    for (int x = 108; x >= 0; x -= 26, n /= 10)
        for (int b = 0; b < 7; b++) box(x + place[b][0], y + place[b][1], place[b][2], place[b][3], bars[n % 10] >> b & 1 ? white : black);
}

static void display_start(void)
{
    const spi_bus_config_t spi = {.sclk_io_num = 40, .mosi_io_num = 39, .miso_io_num = -1, .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = 4096};
    ESP_ERROR_CHECK(spi_bus_initialize(SPI3_HOST, &spi, SPI_DMA_CH_AUTO));
    esp_lcd_panel_io_handle_t io;
    const esp_lcd_panel_io_spi_config_t with = {.dc_gpio_num = 45, .cs_gpio_num = 41, .pclk_hz = 40000000, .lcd_cmd_bits = 8, .lcd_param_bits = 8, .trans_queue_depth = 8};
    ESP_ERROR_CHECK(esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)SPI3_HOST, &with, &io));
    const esp_lcd_panel_dev_config_t dev = {.reset_gpio_num = 21, .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_RGB, .bits_per_pixel = 16};
    ESP_ERROR_CHECK(esp_lcd_new_panel_st7789(io, &dev, &panel));
    esp_lcd_panel_reset(panel);
    esp_lcd_panel_init(panel);
    esp_lcd_panel_set_gap(panel, 52, 40);
    esp_lcd_panel_invert_color(panel, true);
    memset(white, 0xff, sizeof white);
    box(0, 0, 135, 240, black);
    esp_lcd_panel_disp_on_off(panel, true);
    show_number(40, now.number);
    gpio_set_direction(GPIO_NUM_38, GPIO_MODE_OUTPUT);
    gpio_set_level(GPIO_NUM_38, 1);
}

/* Stops the chip on purpose. Nothing in the chip can end this: its watchdogs are off. */
static void IRAM_ATTR NOINLINE_ATTR stop(bool main_clock_off)
{
    esp_cpu_intr_disable(UINT32_MAX);
    if (main_clock_off) rtc_clk_cpu_freq_set_xtal(); /* the clock of the USB port goes with it */
    for (;;) {}
}

/* What ESP-IDF does once at every start (recalib_bbpll in clk.c), as often as one likes. */
static void IRAM_ATTR NOINLINE_ATTR calibrate(uint32_t rounds)
{
    rtc_cpu_freq_config_t was;
    rtc_clk_cpu_freq_get_config(&was);
    portDISABLE_INTERRUPTS();
    for (uint32_t i = 0; i < rounds; i++) {
        rtc_clk_cpu_freq_set_xtal();
        rtc_clk_cpu_freq_set_config(&was);
        esp_rom_delay_us(1000);
    }
    portENABLE_INTERRUPTS();
}

static void start_usb(uint32_t receive_buffer)
{
    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 4096, .rx_buffer_size = receive_buffer};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
}

/* Takes the pull-up off the line D+ and puts it on again. For the computer that is a cable that was pulled out. */
static void unplug(uint32_t us)
{
    const usb_serial_jtag_pull_override_vals_t off = {0}, on = {.dp_pu = 1};
    usb_serial_jtag_ll_phy_enable_pull_override(&off);
    esp_rom_delay_us(us);
    usb_serial_jtag_ll_phy_enable_pull_override(&on);
    usb_serial_jtag_ll_phy_disable_pull_override();
}

/* The port is dead when the computer sends no start-of-frame signal for three seconds. Otherwise one comes every
 * millisecond. The program notes what it sees and tries something: first what the computer has asked for, and if there is
 * still no signal three seconds later, it pulls the cable, so to speak, for a time that changes from try to try. It
 * keeps the account itself, because the computer cannot see what happens meanwhile. What is marked RTC stays through a
 * restart, but not through a cut in the supply. */
enum { NOTHING, UNPLUG, RESET_USB, CALIBRATE, RESTART_SYSTEM, RESTART_SELF, BACK = 100 };
RTC_NOINIT_ATTR static uint32_t cure, first_tried, rtc_check;
static uint32_t deaths; /* since this start */
static uint32_t tries;  /* at the last death */
static uint32_t helped; /* what was tried last then: 1,000 times its kind, and for how many milliseconds it was unplugged */
static bool dead;

static void set_cure(uint32_t kind) { cure = kind; first_tried = NOTHING; rtc_check = kind ^ MAGIC; }

static void note_look(look *l)
{
    l->number = now.number;
    l->seconds = uptime_ms() / 1000;
    look_at(l);
    l->check = esp_rom_crc32_le(0, (const uint8_t *)l, offsetof(look, check));
    const uint32_t index = first_free(LOOKS, LOOKS_SIZE, sizeof *l);
    if (index < LOOKS_SIZE / sizeof *l) esp_partition_write(part, LOOKS + index * sizeof *l, l, sizeof *l);
}

static void try_cure(void)
{
    static const uint16_t ms[] = {1, 3, 10, 30, 100, 300};
    if (!dead) { dead = true; deaths++; tries = first_tried != NOTHING; }
    look l = {.cure = tries == 0 ? cure : UNPLUG};
    if (l.cure == UNPLUG) l.unplug_ms = ms[(now.number + deaths + tries) % 6];
    note_look(&l);
    tries++;
    helped = l.cure * 1000 + l.unplug_ms;
    first_tried = l.cure;
    if (l.cure == UNPLUG) unplug(l.unplug_ms * 1000);
    else if (l.cure == RESET_USB) {
        usb_serial_jtag_driver_uninstall();
        PERIPH_RCC_ATOMIC() { usb_serial_jtag_ll_reset_register(); }
        start_usb(16384);
    } else if (l.cure == CALIBRATE) calibrate(1);
    else if (l.cure == RESTART_SYSTEM) esp_rom_software_reset_system();
    else if (l.cure == RESTART_SELF) esp_restart();
}

static void signal_is_back(void)
{
    if (!dead) { deaths++; tries = 1; helped = first_tried * 1000; } /* the restart itself was the cure */
    dead = false;
    first_tried = NOTHING;
    look l = {.cure = BACK, .unplug_ms = tries};
    note_look(&l);
}

/* The computer gives each question a number, so that it does not take an old answer for a new one. */
static void hello(const char *word, unsigned id)
{
    say("%s id=%u number=%u image=%u reason=%u boot=%u rtc=%u kept_rtc=%u kept_ram=%u up=%u failures=%u commands=%u deaths=%u tries=%u helped=%u\n",
        word, id, (unsigned)now.number, now.image, now.reason, now.boot_ms, (unsigned)now.rtc_ms, now.kept_rtc, now.kept_ram,
        (unsigned)uptime_ms(), (unsigned)power_failures, (unsigned)commands, (unsigned)deaths, (unsigned)tries, (unsigned)helped);
}

static char line[16384];
static bool waits_for_battery; /* stop the chip on purpose as soon as the cable is out */
static uint32_t busy_ms;       /* the program does not read for so long once a line has begun */

static void obey(size_t length)
{
    unsigned a = 0, b = 0;
    static uint8_t page[4096];
    commands++;
    if (sscanf(line, "hello %u", &a) == 1) hello("hello", a);
    else if (strcmp(line, "self") == 0) esp_restart();
    else if (strcmp(line, "system") == 0) esp_rom_software_reset_system();
    else if (strcmp(line, "power") == 0) say("power %d\n", power_write(0x0C, 0xA2));
    else if (strcmp(line, "feed") == 0) say("feed %d\n", power_write(0x0B, 0xA5));
    else if (sscanf(line, "watch %u", &a) == 1) say("watch %d %d\n", power_write(0x0A, (uint8_t)a), power_read(0x0A));
    else if (strcmp(line, "registers") == 0) {
        static const uint8_t ranges[][2] = {{0x00, 0x0A}, {0x10, 0x19}, {0x20, 0x2A}, {0x30, 0x35}, {0x38, 0x3C},
                                            {0x40, 0x45}, {0x48, 0x4A}, {0x50, 0x50}, {0x53, 0x53}};
        say("registers");
        for (size_t i = 0; i < sizeof ranges / 2; i++)
            for (int r = ranges[i][0]; r <= ranges[i][1]; r++) say(" %02x=%02x", r, power_read((uint8_t)r));
        say("\n");
    } else if (strcmp(line, "light") == 0) { /* gives the display power through the power chip's pin 2 */
        const bool good = power_change(0x16, 0x30, 0) && power_change(0x13, 4, 0) && power_change(0x11, 0, 4) && power_change(0x10, 0, 4);
        vTaskDelay(pdMS_TO_TICKS(50));
        if (good && panel == NULL) { display_has_power = MAGIC; display_start(); }
        say("light %d\n", good);
    } else if (sscanf(line, "stop %u", &a) == 1) {
        say("stop %u\n", a);
        vTaskDelay(pdMS_TO_TICKS(50));
        if (a == 2) esp_deep_sleep_start(); /* nothing is set to wake it */
        stop(a == 1);
    } else if (strcmp(line, "battery") == 0) { waits_for_battery = true; say("battery 1\n");
    } else if (sscanf(line, "calibrate %u", &a) == 1) {
        say("calibrate %u\n", a);
        vTaskDelay(pdMS_TO_TICKS(20));
        calibrate(a);
    } else if (sscanf(line, "dump %u %u", &a, &b) == 2) { /* a piece of the log */
        for (; b > 0; a += 256, b -= b < 256 ? b : 256) {
            static char text[520];
            esp_partition_read(part, a, page, 256);
            for (int i = 0; i < 256; i++) sprintf(text + 2 * i, "%02x", page[i]);
            text[512] = '\n';
            for (int sent = 0; sent < 513;) sent += usb_serial_jtag_write_bytes(text + sent, 513 - sent, pdMS_TO_TICKS(1000));
        }
        say("dumped\n");
    } else if (strcmp(line, "clean") == 0) { /* erases the scratch area and says how long four bytes take to write */
        esp_partition_erase_range(part, SCRATCH, SCRATCH_SIZE);
        const int64_t begin = esp_timer_get_time();
        for (uint32_t at = SCRATCH_SIZE - 400; at < SCRATCH_SIZE; at += 4) esp_partition_write(part, SCRATCH + at, &at, 4);
        say("clean %u\n", (unsigned)(esp_timer_get_time() - begin) / 100);
    } else if (strcmp(line, "last words") == 0) { /* how long does the chip go on after the command for a restart? */
        const bool good = power_write(0x0C, 0xA2);
        const int64_t begin = esp_timer_get_time();
        for (uint32_t at = 0; good && at < SCRATCH_SIZE; at += 4) {
            const uint32_t after = (uint32_t)(esp_timer_get_time() - begin);
            esp_partition_write(part, SCRATCH + at, &after, 4);
        }
        say("still here\n");
    } else if (sscanf(line, "work %u", &a) == 1) { /* erases and writes without a pause, until the supply goes in a seconds */
        if (a > 0) { power_write(0x0A, (uint8_t)a); power_write(0x0B, 0xA5); }
        memset(page, 0x55, sizeof page); /* every second bit is a one */
        for (int i = 0; i < 100; i++) { /* not for ever, a flash wears out */
            esp_partition_erase_range(part, SCRATCH, SCRATCH_SIZE);
            for (uint32_t at = 0; at < SCRATCH_SIZE; at += sizeof page) esp_partition_write(part, SCRATCH + at, page, sizeof page);
        }
    } else if (sscanf(line, "buffer %u", &a) == 1) { /* the receive buffer of the USB port */
        usb_serial_jtag_wait_tx_done(pdMS_TO_TICKS(200));
        usb_serial_jtag_driver_uninstall();
        start_usb(a);
        say("buffer %u\n", a);
    } else if (sscanf(line, "cure %u", &a) == 1) { set_cure(a); say("cure %u\n", a);
    } else if (strcmp(line, "look") == 0) { /* the same registers while all is well */
        look l;
        look_at(&l);
        say("look cycles=%u frames=%u", (unsigned)l.cycles, (unsigned)l.frames);
        for (int i = 0; i < 27; i++) say(" %08x=%08x", (unsigned)looked_at[i], (unsigned)l.registers[i]);
        say("\n");
    } else if (sscanf(line, "busy %u", &a) == 1) { busy_ms = a; say("busy %u\n", a);
    } else if (sscanf(line, "make %u %u", &a, &b) == 2 && b <= 16000) { /* a line of so many characters */
        const size_t head = (size_t)sprintf(line, "made ");
        for (unsigned i = 0; i < b; i++) line[head + i] = "0123456789abcdef"[(a = follow(a)) >> 28];
        line[head + b] = '\n';
        for (size_t sent = 0; sent < head + b + 1;) {
            const size_t most = head + b + 1 - sent;
            sent += (size_t)usb_serial_jtag_write_bytes(line + sent, most < 2048 ? most : 2048, pdMS_TO_TICKS(1000));
        }
    } else if (strncmp(line, "check ", 6) == 0) { /* a seed of eight digits, a space, and a line that has to follow from it */
        a = (unsigned)strtoul(line + 6, NULL, 16);
        size_t right = 0;
        while (15 + right < length && line[15 + right] == "0123456789abcdef"[(a = follow(a)) >> 28]) right++;
        say("checked %u of %u\n", (unsigned)right, (unsigned)(length > 15 ? length - 15 : 0));
    } else say("what? %u characters, %.20s\n", (unsigned)length, line);
}

void app_main(void)
{
    now.boot_ms = (uint16_t)esp_log_early_timestamp();
    now.rtc_ms = (uint32_t)(esp_rtc_get_time_us() / 1000);
    now.reason = (uint8_t)esp_rom_get_reset_reason(0);
    now.kept_rtc = compare_and_set(kept_rtc, sizeof kept_rtc / 4);
    now.kept_ram = compare_and_set(kept_ram, sizeof kept_ram / 4);
#ifdef CONFIG_ESP_SYSTEM_BBPLL_RECALIB
    now.image = 1;
#endif
    part = esp_partition_find_first(0x40, 0, "trial");
    ESP_ERROR_CHECK(part == NULL);
    const uint32_t index = first_free(STARTS, STARTS_SIZE, sizeof(entry));
    now.magic = MAGIC;
    now.number = index + 1;
    now.with_first = now.number & 1;
    for (int i = 0; i < 2; i++) {
        if (i == !now.with_first) {
            bootloader_random_enable();
            esp_fill_random(now.with, sizeof now.with);
            bootloader_random_disable();
        } else esp_fill_random(now.without, sizeof now.without);
    }
    now.check = esp_rom_crc32_le(0, (const uint8_t *)&now, offsetof(entry, check));
    if (index < STARTS_SIZE / sizeof(entry)) esp_partition_write(part, STARTS + index * sizeof(entry), &now, sizeof now);
    next_beat = first_free(BEATS, BEATS_SIZE, sizeof(beat));

    if ((cure ^ rtc_check) != MAGIC) set_cure(NOTHING); /* the supply was cut */
    start_usb(16384);
    hello("start", 0);
    if (display_has_power == MAGIC) display_start();

    size_t length = 0;
    for (uint32_t seconds = 0, last = 0;;) {
        static char piece[4096];
        const int n = usb_serial_jtag_read_bytes(piece, sizeof piece, pdMS_TO_TICKS(100));
        for (int i = 0; i < n; i++) {
            if (length == 0 && busy_ms) vTaskDelay(pdMS_TO_TICKS(busy_ms));
            if (piece[i] == '\n') { line[length] = 0; if (length) obey(length); length = 0; }
            else if (length + 1 < sizeof line) line[length++] = piece[i];
        }
        static uint32_t signal_at;
        if (usb_serial_jtag_is_connected() && uptime_ms() >= 300) { /* ESP-IDF takes it for granted at first */
            signal_at = uptime_ms();
            if (dead || first_tried != NOTHING) signal_is_back();
        }
        seconds = uptime_ms() / 1000;
        if (seconds == last) continue;
        last = seconds;
        if (panel != NULL) show_number(100, seconds);
        if (waits_for_battery && uptime_ms() - signal_at >= 10000 && power_write(0x0A, 20) && power_write(0x0B, 0xA5)) stop(false);
        if (cure != NOTHING && uptime_ms() - signal_at >= 3000) { try_cure(); signal_at = uptime_ms(); }
        if (seconds % 5 == 0 && next_beat < BEATS_SIZE / sizeof(beat)) {
            const beat b = {now.number, seconds, commands, ~(now.number ^ seconds ^ commands)};
            esp_partition_write(part, BEATS + next_beat++ * sizeof(beat), &b, sizeof b);
        }
    }
}
