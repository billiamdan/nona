// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proofs for Kani: whatever arrives, the reader does not panic, nothing in it
//! overflows, and it comes to an end. They hold for every datagram of up to
//! [`LONGEST`] bytes. The options are read by the code that `read/proofs.rs` is
//! about.

use super::*;
use crate::read::proofs::any_option;

/// A header, the longest token, and a few options and a payload.
const LONGEST: usize = HEADER_SIZE + Token::MAX_SIZE + 4;

fn any_kind() -> Kind {
    Kind::from_bits(kani::any())
}

/// Whether two slices are the same. It looks at one byte only. That can be any of
/// them, so the answer holds for all.
fn is_same(a: &[u8], b: &[u8]) -> bool {
    let at: usize = kani::any();
    a.len() == b.len() && a.get(at) == b.get(at)
}

#[kani::proof]
#[kani::stub(crate::read::take, any_option)]
#[kani::unwind(14)]
fn a_datagram() {
    let memory: [u8; LONGEST] = kani::any();
    let bytes = kani::slice::any_slice_of_array(&memory);
    if let Ok(datagram) = Datagram::read(bytes) {
        let (first, token) = (bytes[0], datagram.token.as_slice());
        assert!(first >> 6 == 1 && token.len() == usize::from(first & 15));
        assert!(datagram.kind.bits() == first >> 4 & 3 && datagram.code.0 == bytes[1]);
        assert_eq!(datagram.id, u16::from(bytes[2]) << 8 | u16::from(bytes[3]));
        assert!(is_same(token, &bytes[HEADER_SIZE..][..token.len()]));
        assert_eq!(HEADER_SIZE + token.len() + datagram.rest.len(), bytes.len());
        // The options come next, and the payload is the end.
        let payload = datagram.payload;
        assert_eq!(datagram.rest.as_ptr_range().end, bytes.as_ptr_range().end);
        assert!(payload.len() < datagram.rest.len() || payload.is_empty());

        let code = datagram.code;
        match datagram.kind {
            Kind::Confirmable => {}
            Kind::NotConfirmable => assert!(code != Code::EMPTY),
            Kind::Acknowledgement => assert!(!code.is_request()),
            Kind::Reset => assert!(code == Code::EMPTY),
        }
        assert!(code != Code::EMPTY || bytes.len() == HEADER_SIZE);
        assert!(code == Code::EMPTY || code.is_request() || code.is_response());
        kani::cover!(token.len() == 8 && !payload.is_empty());
        kani::cover!(code == Code::EMPTY);
    }
}

/// What is written reads back the same, for a message and a token of these sizes.
fn there_and_back<const MESSAGE: usize, const TOKEN: usize>() {
    let content: [u8; MESSAGE] = kani::any();
    let Ok(message) = Message::read(&content) else {
        return;
    };
    let bytes: [u8; TOKEN] = kani::any();
    let token = Token::new(&bytes).expect("it is short");
    let (kind, id) = (any_kind(), kani::any());
    let mut memory = [0; LONGEST];
    let needed = HEADER_SIZE + TOKEN + MESSAGE - 1;
    assert_eq!(
        Datagram::write(kind, id, token, &message, &mut memory[..needed - 1]),
        Err(WriteError::NoSpace { needed })
    );
    match Datagram::write(kind, id, token, &message, &mut memory[..needed]) {
        Ok(datagram) => {
            assert_eq!(datagram.len(), needed);
            // Options stand for anything here, so the same bytes can read differently.
            if let Ok(read) = Datagram::read(datagram) {
                assert!(read.kind == kind && read.id == id && read.code == message.code());
                assert!(is_same(read.token.as_slice(), &bytes));
                assert!(is_same(read.rest, &content[1..]));
                kani::cover!();
            }
        }
        Err(reason) => assert!(reason == WriteError::Impossible),
    }
}

#[kani::proof]
#[kani::stub(crate::read::take, any_option)]
#[kani::unwind(9)]
fn without_a_token() {
    there_and_back::<4, 0>();
}

#[kani::proof]
#[kani::stub(crate::read::take, any_option)]
#[kani::unwind(9)]
fn with_the_longest_token() {
    there_and_back::<2, { Token::MAX_SIZE }>();
}

/// An empty message can always be read, unless its type cannot be empty.
#[kani::proof]
#[kani::unwind(9)]
fn an_empty_message() {
    let (kind, id) = (any_kind(), kani::any());
    let bytes = Datagram::empty(kind, id);
    match Datagram::read(&bytes) {
        Ok(read) => assert!(read.kind == kind && read.id == id && read.code == Code::EMPTY),
        Err(reason) => assert!(kind == Kind::NotConfirmable && reason == Unreadable::Type),
    }
    kani::cover!(kind == Kind::Reset);
}
