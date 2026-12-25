#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Cargo calls this instead of the compiler. The fuzzer watches which parts of Nona's own code an
# input reaches, and not the borrowed cryptography, which it could only get lost in.
compiler="$1"
shift
case " $* " in
*" --crate-name nona_testkit "*) ;;
*" --crate-name nona_"*)
    set -- "$@" -Cpasses=sancov-module \
        -Cllvm-args=-sanitizer-coverage-level=4 \
        -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
        -Cllvm-args=-sanitizer-coverage-pc-table \
        -Cllvm-args=-sanitizer-coverage-trace-compares
    ;;
esac
exec "$compiler" "$@"
