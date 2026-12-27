# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Measures what the session layer costs on an ESP32-S3 (spike S1). README.md says how. It is no part
# of the firmware, and CI does not build it.

cmake_minimum_required(VERSION 3.22)

# mlkem-native, only for this measurement. To build without the internet, unpack this version
# somewhere and pass -DMLKEM_NATIVE_DIR=<folder>.
set(MLKEM_NATIVE_DIR "" CACHE PATH "Where mlkem-native v2.1.0 is, if it is not to be fetched")
if(NOT MLKEM_NATIVE_DIR)
  set(fetched ${CMAKE_BINARY_DIR}/fetched)
  if(NOT EXISTS ${fetched}/mlkem-native-2.1.0/mlkem/mlkem_native.c)
    message(STATUS "Fetching mlkem-native v2.1.0")
    file(DOWNLOAD https://github.com/pq-code-package/mlkem-native/archive/refs/tags/v2.1.0.tar.gz
      ${fetched}/mlkem-native.tar.gz
      EXPECTED_HASH SHA256=ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598)
    file(ARCHIVE_EXTRACT INPUT ${fetched}/mlkem-native.tar.gz DESTINATION ${fetched})
  endif()
  set(MLKEM_NATIVE_DIR ${fetched}/mlkem-native-2.1.0)
endif()
set(ENV{MLKEM_NATIVE_DIR} ${MLKEM_NATIVE_DIR}) # for components/mlkem

# cost: measures time and memory on the chip. The others are only for their size and never run:
# nothing: a program without Nona. nona-0: with all that a node needs of the core. nona-1: with
# ML-KEM-768 as well.
set(WHAT "cost" CACHE STRING "What to build: cost, nothing, nona-0 or nona-1")
# What else is in the three programs for the size: nothing, or Wi-Fi and a UDP socket.
option(WITH_WIFI "With Wi-Fi, as a real node has it" OFF)
set(ENV{MEASURE_WITH_WIFI} ${WITH_WIFI}) # for main, which needs other components then

set(COMPONENTS main) # and what it needs, and nothing else
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(nona_measure)
