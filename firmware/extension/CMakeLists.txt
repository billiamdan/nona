# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The program of an Extension around the core, without anything of a platform. A port gives it a
# clock, random numbers, a storage and a way to send datagrams.

add_library(nona_extension STATIC extension.c)
target_include_directories(nona_extension PUBLIC include)
target_link_libraries(nona_extension PUBLIC nona_core)
target_compile_options(nona_extension PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)
