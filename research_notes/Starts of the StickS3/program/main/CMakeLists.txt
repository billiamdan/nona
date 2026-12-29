# SPDX-License-Identifier: MIT OR Apache-2.0
idf_component_register(SRCS trial.c PRIV_REQUIRES bootloader_support esp_driver_i2c esp_driver_spi esp_driver_gpio
  esp_driver_usb_serial_jtag esp_hw_support esp_lcd esp_partition esp_timer esp_rom esp_hal_wdt)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra)
