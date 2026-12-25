# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The cryptography of nona/crypto.h over the PSA Crypto API, for the host. The
# library behind it is TF-PSA-Crypto, the cryptographic half of Mbed TLS 4
# (ADR-0030). CMake downloads the pinned release the first time and checks it.
#
# Without the internet, unpack the same release anywhere and pass
# -DFETCHCONTENT_SOURCE_DIR_TF_PSA_CRYPTO=<folder>.

include(FetchContent)
if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW) # another release is then always built anew
endif()
FetchContent_Declare(tf_psa_crypto
  URL https://github.com/Mbed-TLS/TF-PSA-Crypto/releases/download/tf-psa-crypto-1.1.2/tf-psa-crypto-1.1.2.tar.bz2
  URL_HASH SHA256=799764c15cebd0d8cc161c71f9601009b2992f471828739fb4d72573b87f8298)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(TF_PSA_CRYPTO_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(TF_PSA_CRYPTO_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/crypto_config.h" CACHE FILEPATH "" FORCE)
if(NOT CMAKE_BUILD_TYPE)
  # Without this, one key exchange takes 30 times as long.
  add_compile_options(-O2)
endif()
if(NONA_SANITIZE AND NOT NONA_FUZZ)
  # The library too, so that it is noticed if it is told a wrong size. A fuzzer would wait for
  # that most of its time.
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
endif()
FetchContent_MakeAvailable(tf_psa_crypto)

add_library(nona_port_psa STATIC crypto.c)
target_link_libraries(nona_port_psa PUBLIC nona_core PRIVATE tfpsacrypto)
target_compile_options(nona_port_psa PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wimplicit-fallthrough -Werror)
