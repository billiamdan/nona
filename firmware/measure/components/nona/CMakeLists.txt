# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The node core and its port to the borrowed cryptography, as they are in this repository, with the
# same rules and warnings as in firmware/core/CMakeLists.txt.

set(firmware ${CMAKE_CURRENT_LIST_DIR}/../../..)
file(GLOB core ${firmware}/core/src/*.c)
set(port ${firmware}/ports/psa/crypto.c)
idf_component_register(
  SRCS ${core} ${port}
  INCLUDE_DIRS ${firmware}/core/include
  PRIV_REQUIRES mbedtls)
target_compile_options(${COMPONENT_LIB} PRIVATE
  -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)
# The port includes headers of ESP-IDF, and these use an extension of GCC (#include_next).
set_source_files_properties(${port} PROPERTIES COMPILE_OPTIONS -Wno-pedantic)
