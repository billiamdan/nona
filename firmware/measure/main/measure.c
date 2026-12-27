/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "measure.h"

#include <esp_chip_info.h>
#include <esp_cpu.h>
#include <esp_heap_caps.h>
#include <esp_idf_version.h>
#include <esp_private/esp_clk.h>
#include <esp_rom_sys.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <mbedtls/build_info.h>
#include <rom/cache.h>
#include <sdkconfig.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    MOST_STEPS = 24,
    MOST_ROUNDS = 200,
    COLD_ROUNDS = 9,
    MEMORY_ROUNDS = 5,
    STACK_SIZE = 40 * 1024
};

/* Cycles of the processor. 32 bits are enough for 17 seconds at 240 MHz. */
static uint32_t cycles[MOST_STEPS][MOST_ROUNDS];

/* What a step needs of the memory. */
struct need {
    size_t stack, heap, stays;
};

/* A step that is measured has a name with at least one letter. */
static bool is_measured(const struct step *step)
{
    return step->name != ASIDE && step->name[0] != '\0' && step->run != SUM;
}

static void complain(const char *title, const struct step *steps, size_t which)
{
    printf("\nFAILED: %s, step %zu", title, which);
    while (which > 0 && !is_measured(&steps[which])) {
        which--;
    }
    printf(", at or after \"%s\"\n",
           is_measured(&steps[which]) ? steps[which].name : "the beginning");
}

/* Time */

/* Nothing of the program is in the caches after this. The two functions are in the ROM. */
static void empty_the_caches(void)
{
    static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
    portENTER_CRITICAL(&lock);
    Cache_Invalidate_ICache_All();
    Cache_Invalidate_DCache_All(); /* only constants from the flash are in it: there is no PSRAM */
    portEXIT_CRITICAL(&lock);
}

/* Goes through the list so many times. Returns false if a step has not done what it should. */
static bool take_times(const char *title, const struct step *steps, size_t count, unsigned rounds,
                       bool is_cold)
{
    for (unsigned round = 0; round < rounds; round++) {
        uint32_t sum = 0;
        for (size_t i = 0; i < count; i++) {
            if (steps[i].run == SUM) {
                cycles[i][round] = sum;
                continue;
            }
            if (is_cold && is_measured(&steps[i])) {
                empty_the_caches();
            }
            const uint32_t before = esp_cpu_get_cycle_count();
            const bool has_worked = steps[i].run(steps[i].size);
            const uint32_t after = esp_cpu_get_cycle_count();
            if (!has_worked) {
                complain(title, steps, i);
                return false;
            }
            cycles[i][round] = after - before;
            sum += is_measured(&steps[i]) ? after - before : 0;
        }
        vTaskDelay(1); /* so that the other tasks get on, but not in the middle of a step */
    }
    return true;
}

static int compare(const void *a, const void *b)
{
    const uint32_t one = *(const uint32_t *)a, other = *(const uint32_t *)b;
    return (one > other) - (one < other);
}

/* Memory */

static struct {
    const struct step *step;
    TaskHandle_t caller;
    bool has_worked;
    uint32_t cycles;
    const uint8_t *begins; /* the stack pointer right before the step */
    size_t unused;         /* so many bytes at the far end of the stack still have their paint */
} measured;

static void run_in_its_own_task(void *nothing)
{
    (void)nothing;
    measured.begins = (const uint8_t *)esp_cpu_get_sp();
    const uint32_t before = esp_cpu_get_cycle_count();
    measured.has_worked = measured.step->run(measured.step->size);
    measured.cycles = esp_cpu_get_cycle_count() - before;
    /* Before anything else: to give up the processor takes an interrupt, which uses the stack. */
    measured.unused = uxTaskGetStackHighWaterMark(NULL);
    xTaskNotifyGive(measured.caller);
    vTaskSuspend(NULL);
}

/*
 * Runs a step in a task of its own, whose stack is painted, and looks how far the paint is gone. If
 * an interrupt comes at the deepest place, its 192 bytes are in that, too. *heap is the most that
 * the step had from the heap.
 */
static size_t stack_of(const struct step *step, size_t *heap)
{
    static StackType_t stack[STACK_SIZE];
    static StaticTask_t control;
    measured.step = step;
    measured.caller = xTaskGetCurrentTaskHandle();
    /* From here on the heap notes how little was ever free. */
    heap_caps_monitor_local_minimum_free_size_start();
    const size_t before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    const TaskHandle_t task =
        xTaskCreateStaticPinnedToCore(run_in_its_own_task, "measured", STACK_SIZE, NULL,
                                      uxTaskPriorityGet(NULL) + 1, stack, &control, 0);
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    *heap = before - heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    vTaskDelete(task);
    return (size_t)(measured.begins - stack) - measured.unused;
}

/*
 * Goes through the list once. A need is only made smaller: without an interrupt at the deepest
 * place, a step needs the same every time. once is NULL, or gets the time of each step when nothing
 * is in the caches.
 */
static bool look_at_the_memory(const char *title, const struct step *steps, size_t count,
                               struct need *needs, uint32_t *once)
{
    const size_t free_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    size_t of_the_other_side = 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < count; i++) {
        if (steps[i].run == SUM) {
            if (once != NULL) {
                once[i] = sum;
            }
            continue;
        }
        const size_t free_now = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        size_t heap;
        if (once != NULL) {
            empty_the_caches();
        }
        const size_t stack = stack_of(&steps[i], &heap);
        if (!measured.has_worked) {
            complain(title, steps, i);
            return false;
        }
        const size_t free_after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        if (steps[i].name != ASIDE && steps[i].name[0] == '\0') {
            of_the_other_side += free_now - free_after; /* it wraps round if that has given back */
        }
        needs[i].stack = stack < needs[i].stack ? stack : needs[i].stack;
        needs[i].heap = heap < needs[i].heap ? heap : needs[i].heap;
        needs[i].stays = free_before - free_after - of_the_other_side;
        if (once != NULL) {
            once[i] = measured.cycles;
        }
        sum += is_measured(&steps[i]) ? measured.cycles : 0;
    }
    return true;
}

static double microseconds(uint32_t of_cycles)
{
    return of_cycles / (double)esp_rom_get_cpu_ticks_per_us();
}

static void print_need(const struct step *step, const struct need *need)
{
    if (step->run != SUM) {
        printf("%8zu%8zu%8d", need->stack, need->heap, (int)need->stays);
    }
    printf("\n");
}

/* Until everything has been written, and nobody has any work left from that. */
static void wait_for_silence(void)
{
    fflush(stdout);
    vTaskDelay(pdMS_TO_TICKS(100));
}

void measure(const char *title, const struct step *steps, size_t count, unsigned rounds)
{
    static uint32_t cold[MOST_STEPS];
    static struct need needs[MOST_STEPS];
    memset(needs, 0xff, sizeof needs);
    if (count > MOST_STEPS || rounds > MOST_ROUNDS) {
        printf("\nFAILED: %s is too long\n", title);
        return;
    }
    wait_for_silence();
    if (!take_times(title, steps, count, COLD_ROUNDS, true)) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        qsort(cycles[i], COLD_ROUNDS, sizeof cycles[i][0], compare);
        cold[i] = cycles[i][COLD_ROUNDS / 2];
    }
    if (!take_times(title, steps, count, 1, false) || /* fills the caches */
        !take_times(title, steps, count, rounds, false)) {
        return;
    }
    for (int round = 0; round < MEMORY_ROUNDS; round++) {
        if (!look_at_the_memory(title, steps, count, needs, NULL)) {
            return;
        }
    }
    printf("\n== %s ==\n%u rounds; times in microseconds, memory in bytes\n", title, rounds);
    printf("%-38s%11s%11s%11s%11s%8s%8s%8s\n", "", "median", "shortest", "longest", "cold",
           "stack", "heap", "stays");
    for (size_t i = 0; i < count; i++) {
        if (!is_measured(&steps[i]) && steps[i].run != SUM) {
            continue;
        }
        qsort(cycles[i], rounds, sizeof cycles[i][0], compare);
        printf("%-38s%11.1f%11.1f%11.1f%11.1f", steps[i].name,
               microseconds(cycles[i][rounds / 2]), microseconds(cycles[i][0]),
               microseconds(cycles[i][rounds - 1]), microseconds(cold[i]));
        print_need(&steps[i], &needs[i]);
    }
}

void measure_once(const char *title, const struct step *steps, size_t count)
{
    static struct need needs[MOST_STEPS];
    static uint32_t times[MOST_STEPS];
    memset(needs, 0xff, sizeof needs);
    wait_for_silence();
    if (count > MOST_STEPS || !look_at_the_memory(title, steps, count, needs, times)) {
        return;
    }
    printf("\n== %s ==\na single time; time in microseconds, memory in bytes\n", title);
    printf("%-38s%11s%8s%8s%8s\n", "", "time", "stack", "heap", "stays");
    for (size_t i = 0; i < count; i++) {
        if (is_measured(&steps[i]) || steps[i].run == SUM) {
            printf("%-38s%11.1f", steps[i].name, microseconds(times[i]));
            print_need(&steps[i], &needs[i]);
        }
    }
}

void measure_conditions(void)
{
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    printf("\n== Conditions ==\n");
    printf("chip                  %s, revision %d.%d, one core in use\n", CONFIG_IDF_TARGET,
           chip.revision / 100, chip.revision % 100);
    printf("processor clock       %d MHz\n", esp_clk_cpu_freq() / 1000000);
    printf("ESP-IDF               %s, GCC %s\n", esp_get_idf_version(), __VERSION__);
    printf("Mbed TLS              %s\n", MBEDTLS_VERSION_STRING);
#if CONFIG_COMPILER_OPTIMIZATION_PERF
    printf("compiled for          speed (-O2)\n");
#elif CONFIG_COMPILER_OPTIMIZATION_SIZE
    printf("compiled for          size (-Os)\n");
#else
    printf("compiled for          neither speed nor size\n");
#endif
#if CONFIG_MBEDTLS_COMPILER_OPTIMIZATION_PERF
    printf("Mbed TLS for          speed (-O2)\n");
#else
    printf("Mbed TLS for          size (-Os)\n");
#endif
    /* CONFIG_ESPTOOLPY_FLASHMODE is how the chip starts, and says "dio" for both. */
#if CONFIG_ESPTOOLPY_FLASHMODE_QIO
    printf("flash                 over four lines (QIO), %s\n", CONFIG_ESPTOOLPY_FLASHFREQ);
#else
    printf("flash                 over two lines (DIO), %s\n", CONFIG_ESPTOOLPY_FLASHFREQ);
#endif
    printf("caches                %d KB for instructions, %d KB for data\n",
           CONFIG_ESP32S3_INSTRUCTION_CACHE_SIZE / 1024, CONFIG_ESP32S3_DATA_CACHE_SIZE / 1024);
#if CONFIG_MBEDTLS_HARDWARE_SHA
    printf("SHA-256               by the hardware of the chip\n");
#else
    printf("SHA-256               by the processor\n");
#endif
#if CONFIG_MBEDTLS_HARDWARE_MPI
    printf("large numbers         by the hardware of the chip\n");
#else
    printf("large numbers         by the processor\n");
#endif
#if CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM
    printf("base point of P-256   with a table in the flash\n");
#else
    printf("base point of P-256   without a table\n");
#endif
    printf("free heap             %zu bytes\n", heap_caps_get_free_size(MALLOC_CAP_8BIT));
}
