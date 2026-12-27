# SPDX-License-Identifier: MIT OR Apache-2.0
#
# ML-KEM-768 of mlkem-native, for the measurement only.

set(library $ENV{MLKEM_NATIVE_DIR})
idf_component_register(
  SRCS on_stack.c on_heap.c
  INCLUDE_DIRS . ${library}/test/test_vectors
  PRIV_INCLUDE_DIRS ${library}/mlkem)
target_compile_definitions(${COMPONENT_LIB} PRIVATE MLK_CONFIG_FILE="config.h")
