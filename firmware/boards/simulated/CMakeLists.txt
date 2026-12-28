# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The simulated node, a program on a computer with POSIX.

add_executable(simulated-node main.c board.c)
target_link_libraries(simulated-node PRIVATE nona_extension nona_port_posix nona_port_psa tfpsacrypto)
target_compile_options(simulated-node PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)
