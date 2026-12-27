// SPDX-License-Identifier: MIT OR Apache-2.0

//! `unsafe` is forbidden in every other crate (ADR-0025, ADR-0044). A crate that forgets to take
//! the lints of the workspace would not notice.

use std::path::Path;

#[test]
fn every_other_crate_takes_the_lints_of_the_workspace() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |path: &Path| std::fs::read_to_string(path).expect("a file");
    let workspace = read(&crates.join("../Cargo.toml"));
    assert!(workspace.contains("[workspace.lints.rust]\nunsafe_code = \"forbid\"\n"));

    let mut without = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("a folder") {
        let folder = entry.expect("an entry").path();
        if folder.join("Cargo.toml").exists()
            && !read(&folder.join("Cargo.toml")).contains("[lints]\nworkspace = true\n")
        {
            without.push(folder.file_name().expect("a name").to_owned());
        }
    }
    assert_eq!(without, ["nona-clock"]);
}
