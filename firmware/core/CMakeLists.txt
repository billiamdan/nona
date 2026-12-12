# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The portable node core (ADR-0016). This file builds it for the host, where
# its tests run and where it doubles as the simulated Extension node.
# Hardware hosts (ESP-IDF first, Zephyr later) wrap the same sources from
# firmware/ports/.

cmake_minimum_required(VERSION 3.20)
project(nona_core VERSION 0.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NONA_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" ON)

add_library(nona_core STATIC src/nona.c)
target_include_directories(nona_core PUBLIC include)
target_compile_options(nona_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Werror)

if(NONA_SANITIZE)
  target_compile_options(nona_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(nona_core PUBLIC -fsanitize=address,undefined)
endif()

include(CTest)
if(BUILD_TESTING)
  add_executable(test_version tests/test_version.c)
  target_link_libraries(test_version PRIVATE nona_core)
  target_compile_options(test_version PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME version COMMAND test_version)
endif()
