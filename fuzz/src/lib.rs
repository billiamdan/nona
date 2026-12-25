// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the targets share: the C side, which answers in the same process, and the comparison.

use std::ffi::{CStr, CString, c_char};
use std::sync::Once;

/// `struct text` in `firmware/core/tests/support.h`.
#[repr(C)]
struct Text {
    data: *mut c_char,
    size: usize,
    capacity: usize,
}

// SAFETY: these are the functions of firmware/core/tests/answer.h, cbor_support.h and support.h
// and of nona/crypto.h, with the types that they have there.
unsafe extern "C" {
    fn nona_crypto_start() -> bool;
    fn answer(line: *const c_char, answer: *mut Text);
    fn judge_line(line: *const c_char, verdict: *mut Text) -> *const c_char;
    fn forget_nodes();
    fn text_free(text: *mut Text);
}

/// What the C side says to this line, in the notation of `spec/vectors/README.md`.
pub fn ask_c(line: &str) -> String {
    static START: Once = Once::new();
    let question = CString::new(line).expect("a line of text");
    let mut text = Text {
        data: std::ptr::null_mut(),
        size: 0,
        capacity: 0,
    };
    // SAFETY: the question ends with a zero, and the text is as empty as `struct text` can be.
    // It is read before it is freed. A target runs in one thread, so no two calls overlap.
    unsafe {
        START.call_once(|| assert!(nona_crypto_start()));
        if line.starts_with("item ") || line.starts_with("sequence ") {
            judge_line(question.as_ptr(), &mut text);
        } else {
            answer(question.as_ptr(), &mut text);
        }
        assert!(!text.data.is_null(), "there is no answer to {line}");
        let result = CStr::from_ptr(text.data).to_string_lossy().into_owned();
        text_free(&mut text);
        result
    }
}

/// Lets the C side live through the same story, from the beginning. It has to give the same
/// result at every step.
pub fn compare(story: &[(String, String)]) {
    // SAFETY: it only gives back what the answers before have left.
    unsafe { forget_nodes() };
    for (at, (line, rust)) in story.iter().enumerate() {
        let c = ask_c(line);
        if *rust != c {
            let before = story[..at].iter();
            let before: String = before.map(|(line, r)| format!("{line} = {r}\n")).collect();
            panic!("the two sides differ:\n{before}{line}\nRust: {rust}\n   C: {c}");
        }
    }
}
