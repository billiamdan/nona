# SPDX-License-Identifier: MIT OR Apache-2.0
# The program of the trial at the board. No part of the firmware, and CI does not build it.
cmake_minimum_required(VERSION 3.22)
set(COMPONENTS main) # and what it needs, and nothing else
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(trial)
