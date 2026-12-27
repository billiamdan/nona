/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* Measures what a session costs a node on this chip, prints it, and begins again after a while. */

#include <esp_system.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <stdio.h>

#include "nona/crypto.h"
#include "steps.h"

void app_main(void)
{
    vTaskDelay(pdMS_TO_TICKS(3000)); /* until somebody listens */
    measure_conditions();
    measure_first();
    if (nona_crypto_start()) {
        measure_borrowed();
        measure_session();
    } else {
        printf("\nFAILED: the cryptography does not start\n");
    }
    printf("\nThat was all.\n");
    fflush(stdout);
    vTaskDelay(pdMS_TO_TICKS(60000));
    esp_restart(); /* so that everything begins anew, also what happens only once */
}
