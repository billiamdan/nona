// SPDX-License-Identifier: MIT OR Apache-2.0

//! How the messages of a handshake look on the way: `spec/02-session.md`, sections 3.7, 3.10
//! and 3.11.

use alloc::vec;
use alloc::vec::Vec;

use nona_coap::{Code, Datagram, Kind, Message, Options, Token, Writer, option};

const PATH: [&[u8]; 2] = [b".well-known", b"edhoc"];
/// The numbers of `application/edhoc+cbor-seq` and `application/cid-edhoc+cbor-seq`.
const EDHOC: [u8; 1] = [64];
const EDHOC_BEHIND_ID: [u8; 1] = [65];
/// A server may need these to find out that a request is for it.
const MAY_BE_CRITICAL: [u16; 3] = [option::URI_HOST, option::URI_PORT, option::URI_PATH];

/// What an answer says that is not a message of the handshake (RFC 9528, section 6).
const WRONG_SUITE: &[u8] = b"\x02\x02";
const REFUSED: &[u8] = b"\x01\x67refused";

/// All around a message takes less than this.
const MOST_AROUND: usize = 64;

/// Whether this request is for the path of the handshake, without anything else that has to be
/// understood.
fn is_for_path(code: Code, options: Options<'_>) -> bool {
    let is_path = |o: &nona_coap::CoapOption<'_>| o.number == option::URI_PATH;
    let path = options.filter(is_path).map(|option| option.value);
    code == Code::POST && path.eq(PATH) && options.unknown_critical(&MAY_BE_CRITICAL).is_none()
}

pub(crate) fn is_for_handshake(request: &Datagram<'_>) -> bool {
    is_for_path(request.code, request.options())
}

/// Whether this is a call of a Head that may have lost its session.
pub(crate) fn is_call(request: &Datagram<'_>) -> bool {
    request.kind == Kind::NotConfirmable
        && request.token.as_slice().is_empty()
        && request.payload().is_empty()
        && is_for_handshake(request)
}

pub(crate) fn is_protected(datagram: &Datagram<'_>) -> bool {
    datagram.options().any(|o| o.number == option::OSCORE)
}

/// The request with which a Head asks a node for another handshake, under the protection of
/// their session (section 3.9): a POST to the path of the handshake. The answer to it is
/// [`Code::CHANGED`].
pub const WISH: &[u8] = b"\x02\xbb.well-known\x05edhoc";

/// Whether a protected request is one like [`WISH`].
pub fn asks_for_handshake(request: &Message<'_>) -> bool {
    is_for_path(request.code(), request.options()) && request.payload().is_empty()
}

/// Writes a datagram. It is empty if that is not possible, which cannot happen with what is
/// written here.
fn write(
    header: (Kind, u16, Token),
    code: Code,
    is_request: bool,
    content: Option<([u8; 1], &[&[u8]])>,
) -> Vec<u8> {
    let payload = content.map(|(_, parts)| parts.concat()).unwrap_or_default();
    let room = payload.len().saturating_add(MOST_AROUND);
    let [mut message, mut datagram] = [vec![0; room], vec![0; room]];
    let mut writer = Writer::new(&mut message, code);
    if is_request {
        for segment in PATH {
            writer.option(option::URI_PATH, segment);
        }
    }
    if let Some((format, _)) = content {
        writer.option(option::CONTENT_FORMAT, &format);
    }
    writer.payload(&payload);
    let (kind, id, token) = header;
    let size = writer.finish().ok().and_then(|message| {
        let written = Datagram::write(kind, id, token, &message, &mut datagram);
        written.ok().map(<[u8]>::len)
    });
    datagram.truncate(size.unwrap_or(0));
    datagram
}

/// A request of the node: what stands in front of the message, and the message.
pub(crate) fn request(id: u16, token: Token, front: &[u8], message: &[u8]) -> Vec<u8> {
    let content = Some((EDHOC_BEHIND_ID, &[front, message][..]));
    write((Kind::Confirmable, id, token), Code::POST, true, content)
}

/// The answer of the Head to the request with this message ID and token.
pub(crate) fn answer(id: u16, token: Token, message: &[u8]) -> Vec<u8> {
    let header = (Kind::Acknowledgement, id, token);
    write(header, Code::CHANGED, false, Some((EDHOC, &[message])))
}

/// The same if the Head has refused the message.
pub(crate) fn error(id: u16, token: Token, is_about_suite: bool) -> Vec<u8> {
    let header = (Kind::Acknowledgement, id, token);
    let message = if is_about_suite { WRONG_SUITE } else { REFUSED };
    write(header, Code::BAD_REQUEST, false, Some((EDHOC, &[message])))
}

/// The call of a Head.
pub(crate) fn call(id: u16) -> Vec<u8> {
    let header = (Kind::NotConfirmable, id, Token::default());
    write(header, Code::POST, true, None)
}
