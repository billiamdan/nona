// SPDX-License-Identifier: MIT OR Apache-2.0

//! One end of a handshake, by lakers, a library by other people. This belongs to
//! `edhoc_outside.py`, which says how to build and run it, and what the lines mean that this
//! program reads.

use std::io::BufRead as _;

use lakers::*;
use lakers_crypto::{Crypto, default_crypto};

/// What this node shares with the other one.
#[derive(Clone)]
struct Shared {
    initiator: Credential,
    responder: Credential,
}

/// What it waits for, or that it is done.
enum Node {
    Nothing,
    Message2(LakeInitiatorWaitM2<Crypto>),
    Message3(LakeResponderWaitM3<Crypto>),
    Message4(LakeInitiatorWaitM4<Crypto>),
    Began(LakeInitiatorDone<Crypto>),
    Answered(LakeResponderDone<Crypto>),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.trim_matches('-').as_bytes().chunks(2);
    let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.map(byte).collect()
}

/// An ID as lakers wants to have it: as it stands in a message.
fn id(bytes: &[u8]) -> ConnId {
    let encoded = match bytes {
        [0..=0x17 | 0x20..=0x37] => bytes.to_vec(),
        _ => [&[0x40 | bytes.len() as u8], bytes].concat(),
    };
    ConnId::from_decoder(&mut CBORDecoder::new(&encoded)).expect("an ID that lakers can have")
}

fn shared(words: &[&str]) -> Shared {
    let [name, key, initiator, responder] = [0, 1, 2, 3].map(|i| unhex(words[i]));
    let credential = |bytes: &[u8]| {
        let key = BufferPsk::new_from_slice(&key).expect("a key that lakers can have");
        let bytes = BufferCred::new_from_slice(bytes).expect("a short credential");
        let name = BufferKid::new_from_slice(&name).expect("a short name");
        Credential::new_ccs_symmetric(bytes, key).with_kid(name)
    };
    Shared {
        initiator: credential(&initiator),
        responder: credential(&responder),
    }
}

fn message<const N: usize>(bytes: &str) -> LakeBuffer<N> {
    LakeBuffer::new_from_slice(&unhex(bytes)).expect("a message that lakers can take")
}

fn step(node: Node, shared: &Shared, words: &[&str]) -> Result<(Node, String), LAKEError> {
    let nothing = EadItems::new();
    let by_name = CredentialTransfer::ByReference;
    Ok(match (words, node) {
        (["begin", own_id], _) => {
            let suite = LAKESuite::CipherSuite2;
            let node = LakeInitiator::new(default_crypto(), LAKEMethod::PSK, suite);
            let (node, message) = node.prepare_message_1(Some(id(&unhex(own_id))), &nothing)?;
            (Node::Message2(node), hex(message.as_slice()))
        }
        (["1", received, own_id], _) => {
            let who = ResponderIdentity::Psk;
            let node = LakeResponder::new(default_crypto(), who, shared.responder.clone());
            let (node, ..) = node.process_message_1(&message(received))?;
            let own_id = Some(id(&unhex(own_id)));
            let (node, message) = node.prepare_message_2(by_name, own_id, &nothing)?;
            (Node::Message3(node), hex(message.as_slice()))
        }
        (["2", received], Node::Message2(node)) => {
            let (mut node, ..) = node.parse_message_2(&message(received))?;
            node.set_identity(InitiatorIdentity::Psk, shared.initiator.clone())?;
            let node = node.verify_message_2(Some(shared.responder.clone()))?;
            let (node, message, _) = node.prepare_message_3(by_name, &nothing)?;
            (Node::Message4(node), hex(message.as_slice()))
        }
        (["3", received], Node::Message3(node)) => {
            let known = Some(shared.initiator.clone());
            let find = |name: &IdCred| credential_check_or_fetch(known.clone(), name.clone());
            let message = message(received);
            let (node, ..) = node.parse_message_3_with_credential_lookup(&message, find)?;
            let (node, _) = node.verify_message_3(shared.initiator.clone())?;
            let (node, message) = node.prepare_message_4(&nothing)?;
            (Node::Answered(node), hex(message.as_slice()))
        }
        (["4", received], Node::Message4(node)) => {
            let (node, _) = node.process_message_4(&message(received))?;
            (Node::Began(node), "ok".into())
        }
        (["export", label, size], mut node) => {
            let mut output = vec![0; size.parse().unwrap()];
            let label = label.parse().unwrap();
            match &mut node {
                Node::Began(node) => node.lake_exporter(label, &[], &mut output),
                Node::Answered(node) => node.lake_exporter(label, &[], &mut output),
                _ => panic!("the handshake is not over"),
            }
            (node, hex(&output))
        }
        _ => panic!("not what this node can do now: {words:?}"),
    })
}

fn main() {
    let mut node = Node::Nothing;
    let mut known = None;
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("a line of text");
        let words: Vec<&str> = line.split(' ').collect();
        if words[0] == "share" {
            known = Some(shared(&words[1..]));
            println!("ok");
            continue;
        }
        let before = std::mem::replace(&mut node, Node::Nothing);
        let known = known.as_ref().expect("a shared key first");
        match step(before, known, &words) {
            Ok((after, result)) => {
                node = after;
                println!("{result}");
            }
            Err(error) => println!("no: {error:?}"),
        }
    }
}
