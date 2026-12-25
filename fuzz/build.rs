// SPDX-License-Identifier: MIT OR Apache-2.0

//! Links the C core that run.py has built, with the tests' answers in front of it.

fn main() {
    let folder = std::env::var("NONA_FUZZ_CORE").expect("run.py says where the C core is");
    println!("cargo:rerun-if-env-changed=NONA_FUZZ_CORE");
    let libraries = [
        ("", "nona_answers"),
        ("port-psa", "nona_port_psa"),
        ("", "nona_core"),
        ("_deps/tf_psa_crypto-build/core", "tfpsacrypto"),
    ];
    for (place, name) in libraries {
        println!("cargo:rustc-link-search=native={folder}/{place}");
        println!("cargo:rustc-link-lib=static={name}");
        println!("cargo:rerun-if-changed={folder}/{place}/lib{name}.a");
    }
    // The C side runs with its sanitizers.
    println!("cargo:rustc-link-arg=-fsanitize=address,undefined");
}
