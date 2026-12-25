# SPDX-License-Identifier: MIT OR Apache-2.0
#
# What a node needs from a computer with POSIX: a UDP socket, a clock, random
# numbers, and a place for a few lines that survive a loss of power. And the lines
# of the standard input, for a node that is told there what to do.

add_library(nona_port_posix STATIC posix.c)
target_include_directories(nona_port_posix PUBLIC .)
target_link_libraries(nona_port_posix PUBLIC nona_core)
target_compile_options(nona_port_posix PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)
