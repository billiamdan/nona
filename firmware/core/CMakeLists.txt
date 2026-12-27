# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The portable node core (ADR-0016). This file builds it for the host, where
# its tests run and where it doubles as the simulated Extension node.
# Hardware hosts (ESP-IDF first, Zephyr later) wrap the same sources from
# firmware/ports/.

cmake_minimum_required(VERSION 3.20)
project(nona_core VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NONA_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" ON)
option(NONA_FUZZ "Let a fuzzer see which parts of the core it reaches (fuzz/run.py)" OFF)

# src/credential.c, src/edhoc.c, src/node.c, src/oscore.c and src/record.c need the functions
# that nona/crypto.h asks a port for.
add_library(nona_core STATIC
  src/block.c src/cbor.c src/coap.c src/credential.c src/crypto.c src/descriptor.c src/edhoc.c
  src/handshake.c src/node.c src/nona.c src/oscore.c src/peer.c src/reason.c src/record.c)
target_include_directories(nona_core PUBLIC include)
target_compile_options(nona_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)

if(NONA_SANITIZE)
  # Undefined behaviour ends the program. By default it is only reported, and the
  # test would pass.
  target_compile_options(nona_core PUBLIC
    -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(nona_core PUBLIC -fsanitize=address,undefined)
endif()

if(NONA_FUZZ)
  # Clang only.
  target_compile_options(nona_core PRIVATE
    -fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp)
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

  nona_session_test_program(test_crypto tests/test_crypto.c)
  add_test(NAME crypto COMMAND test_crypto)

  nona_session_test_program(test_oscore tests/test_oscore.c)
  add_test(NAME oscore COMMAND test_oscore)

  nona_session_test_program(test_edhoc tests/test_edhoc.c)
  add_test(NAME edhoc COMMAND test_edhoc)

  nona_session_test_program(test_handshake tests/test_handshake.c)
  add_test(NAME handshake COMMAND test_handshake)

  nona_session_test_program(test_peer tests/test_peer.c)
  add_test(NAME peer COMMAND test_peer)

  # The port under other names, so that the tests can stand in between and fail.
  add_library(nona_port_psa_behind OBJECT ../ports/psa/crypto.c)
  target_link_libraries(nona_port_psa_behind PRIVATE nona_core tfpsacrypto)
  foreach(name derive_key derive_bytes seal open destroy digest extract extract_bytes expand
      expand_key expand_bytes make_key_pair check_public_key encapsulate decapsulate
      public_key_of check_verifying_key verify)
    target_compile_definitions(nona_port_psa_behind PRIVATE nona_crypto_${name}=real_${name})
  endforeach()
  set(behind $<TARGET_OBJECTS:nona_port_psa_behind>)
  nona_test_program(test_oscore_failures tests/test_oscore_failures.c ${behind})
  nona_test_program(test_edhoc_failures tests/test_edhoc_failures.c tests/failing.c ${behind})
  nona_test_program(test_handshake_failures
    tests/test_handshake_failures.c tests/failing.c ${behind})
  nona_test_program(test_credential
    tests/test_credential.c tests/failing.c tests/line.c tests/support.c ${behind})
  foreach(name oscore_failures edhoc_failures handshake_failures)
    target_link_libraries(test_${name} PRIVATE tfpsacrypto)
    add_test(NAME ${name} COMMAND test_${name})
  endforeach()
  target_link_libraries(test_credential PRIVATE tfpsacrypto)
  add_test(NAME credential COMMAND test_credential ${vectors}/01-credentials.txt)
  nona_test_program(test_node
    tests/test_node.c tests/failing.c tests/line.c tests/support.c ${behind})
  target_link_libraries(test_node PRIVATE tfpsacrypto)
  add_test(NAME node COMMAND test_node ${vectors}/04-descriptors.txt)

  # And once more, over functions in the place of the library's own, which can fail.
  add_library(nona_port_psa_above OBJECT ../ports/psa/crypto.c)
  target_link_libraries(nona_port_psa_above PRIVATE nona_core tfpsacrypto)
  foreach(name import_key export_public_key destroy_key hash_setup hash_update hash_finish
      verify_hash)
    target_compile_definitions(nona_port_psa_above PRIVATE psa_${name}=planted_${name})
  endforeach()
  nona_test_program(test_port_failures ../ports/psa/test_failures.c
    $<TARGET_OBJECTS:nona_port_psa_above>)
  target_link_libraries(test_port_failures PRIVATE tfpsacrypto)
  add_test(NAME port_failures COMMAND test_port_failures)

  set(answer tests/answer.c tests/answer_credential.c tests/answer_edhoc.c
    tests/answer_handshake.c tests/answer_offering.c tests/line.c tests/read_table.c tests/support.c
    ../ports/psa/test_import_key.c)
  nona_session_test_program(test_session_vectors tests/test_session_vectors.c ${answer})
  target_include_directories(test_session_vectors PRIVATE tests)
  foreach(name signatures credentials)
    add_test(NAME ${name}_vectors COMMAND test_session_vectors ${vectors}/01-${name}.txt)
  endforeach()
  foreach(name cryptography coap oscore datagrams blocks transport edhoc handshake)
    add_test(NAME ${name}_vectors COMMAND test_session_vectors ${vectors}/02-${name}.txt)
  endforeach()
  add_test(NAME node_vectors COMMAND test_session_vectors ${vectors}/03-node.txt)
  add_test(NAME descriptors_vectors COMMAND test_session_vectors ${vectors}/04-descriptors.txt)

  # The same answers for fuzz/run.py, which asks in the same process.
  add_library(nona_answers STATIC EXCLUDE_FROM_ALL ${answer} tests/cbor_support.c)
  target_link_libraries(nona_answers PRIVATE nona_core nona_port_psa tfpsacrypto)
  target_include_directories(nona_answers PRIVATE tests)

  # These are not tests. Two of them answer the tests on the Rust side that are named
  # rust_and_c_agree and compare the two sides. The third one is a node on the
  # network, for crates/nona-peer/tests/nodes.rs and tests/coap_outside.py.
  nona_test_program(cbor_judge tests/cbor_judge.c ${cbor_support})
  nona_session_test_program(session_judge tests/session_judge.c ${answer})
  target_include_directories(session_judge PRIVATE tests)
  add_subdirectory(../extension extension)
  if(UNIX)
    add_subdirectory(../ports/posix port-posix)
    nona_session_test_program(coap_node tests/coap_node.c)
    target_link_libraries(coap_node PRIVATE nona_port_posix)
    # The simulated node, for the demo and for the tests that play it.
    add_subdirectory(../boards/simulated simulated)
    set_target_properties(simulated-node PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    # The same node without a computer around it, for crates/nona-head/tests.
    nona_session_test_program(node_judge ../extension/judge.c ../boards/simulated/board.c)
    target_link_libraries(node_judge PRIVATE nona_extension nona_port_posix)
  endif()
endif()
