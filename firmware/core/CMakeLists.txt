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

# src/oscore.c needs the functions that nona/crypto.h asks a port for.
add_library(nona_core STATIC
  src/block.c src/cbor.c src/coap.c src/crypto.c src/nona.c src/oscore.c src/peer.c)
target_include_directories(nona_core PUBLIC include)
target_compile_options(nona_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)

if(NONA_SANITIZE)
  # Undefined behaviour ends the program. By default it is only reported, and the
  # test would pass.
  target_compile_options(nona_core PUBLIC
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(nona_core PUBLIC -fsanitize=address,undefined)
endif()

include(CTest)
if(BUILD_TESTING)
  function(nona_test_program name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE nona_core)
    target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endfunction()

  nona_test_program(test_version tests/test_version.c)
  add_test(NAME version COMMAND test_version)

  nona_test_program(test_cbor tests/test_cbor.c)
  add_test(NAME cbor COMMAND test_cbor)

  set(vectors ${CMAKE_CURRENT_SOURCE_DIR}/../../spec/vectors)
  set(cbor_support tests/cbor_support.c tests/support.c)
  nona_test_program(test_cbor_vectors tests/test_cbor_vectors.c ${cbor_support})
  add_test(NAME cbor_vectors COMMAND test_cbor_vectors ${vectors}/00-encoding.txt)

  nona_test_program(test_coap tests/test_coap.c)
  add_test(NAME coap COMMAND test_coap)

  # What needs cryptography runs over the port for the PSA Crypto API.
  add_subdirectory(../ports/psa port-psa)
  function(nona_session_test_program name)
    nona_test_program(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE nona_port_psa tfpsacrypto)
  endfunction()

  nona_session_test_program(test_oscore tests/test_oscore.c)
  add_test(NAME oscore COMMAND test_oscore)

  nona_session_test_program(test_peer tests/test_peer.c)
  add_test(NAME peer COMMAND test_peer)

  # The port under other names, so that the test can stand in between and fail.
  add_library(nona_port_psa_behind OBJECT ../ports/psa/crypto.c)
  target_link_libraries(nona_port_psa_behind PRIVATE nona_core tfpsacrypto)
  target_compile_definitions(nona_port_psa_behind PRIVATE
    nona_crypto_derive_key=real_derive_key nona_crypto_derive_bytes=real_derive_bytes
    nona_crypto_seal=real_seal nona_crypto_open=real_open nona_crypto_destroy=real_destroy)
  nona_test_program(test_oscore_failures
    tests/test_oscore_failures.c $<TARGET_OBJECTS:nona_port_psa_behind>)
  target_link_libraries(test_oscore_failures PRIVATE tfpsacrypto)
  add_test(NAME oscore_failures COMMAND test_oscore_failures)

  set(answer tests/answer.c tests/support.c ../ports/psa/test_import_key.c)
  nona_session_test_program(test_session_vectors tests/test_session_vectors.c ${answer})
  target_include_directories(test_session_vectors PRIVATE tests)
  foreach(name cryptography coap oscore datagrams blocks transport)
    add_test(NAME ${name}_vectors COMMAND test_session_vectors ${vectors}/02-${name}.txt)
  endforeach()

  # These are not tests. Two of them answer the tests on the Rust side that are named
  # rust_and_c_agree and compare the two sides. The third one is a node on the
  # network, for tests/coap_outside.py.
  nona_test_program(cbor_judge tests/cbor_judge.c ${cbor_support})
  nona_session_test_program(session_judge tests/session_judge.c ${answer})
  target_include_directories(session_judge PRIVATE tests)
  if(UNIX)
    add_subdirectory(../ports/posix port-posix)
    nona_session_test_program(coap_node tests/coap_node.c)
    target_link_libraries(coap_node PRIVATE nona_port_posix)
  endif()
endif()
