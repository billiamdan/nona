// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runs the notation of `spec/vectors/README.md` for `02-oscore.txt`.

use std::collections::HashMap;

use nona_coap::{Message, Options, Unreadable};
use nona_oscore::{Aead, Context, Exchange, Hash, Origin, Parameters, Received, Refusal, Unproven};
use nona_testkit::{hex, unhex};

/// The nodes of one story.
#[derive(Default)]
pub struct Story {
    nodes: HashMap<String, Node>,
}

struct Node {
    context: Context,
    sent: HashMap<String, Exchange>,
    received: HashMap<String, Request>,
}

enum Request {
    Accepted(Origin),
    Unproven(Unproven),
}

enum No {
    Refused(Refusal),
    Unreadable(Unreadable),
}

impl From<Refusal> for No {
    fn from(refusal: Refusal) -> Self {
        No::Refused(refusal)
    }
}

impl From<Unreadable> for No {
    fn from(unreadable: Unreadable) -> Self {
        No::Unreadable(unreadable)
    }
}

impl Story {
    /// Does what one line says, and returns what comes out.
    pub fn run(&mut self, line: &str) -> String {
        // Room for the largest message, and to spare.
        let mut out = [0; 5000];
        let result = match self.try_run(line, &mut out) {
            Ok(result) => result,
            Err(No::Refused(refusal)) => format!("refused {}", refusal.name()),
            Err(No::Unreadable(unreadable)) => format!("unreadable {}", unreadable.name()),
        };
        if line.starts_with("verify") && !result.starts_with("accepted") {
            assert_eq!(out, [0; 5000], "nothing is left of what was not accepted");
        }
        result
    }

    fn try_run(&mut self, line: &str, out: &mut [u8]) -> Result<String, No> {
        let words: Vec<&str> = line.split(' ').collect();
        if let [
            "context",
            node,
            secret,
            salt,
            id_context,
            sender,
            recipient,
            stored,
        ] = words[..]
        {
            // A failed start leaves no node behind, not even the one before.
            self.nodes.remove(node);
            let id_context = (id_context != "none").then(|| unhex(id_context));
            let context = Context::start(
                &Parameters {
                    aead: Aead::AesCcm16_64_128,
                    hash: Hash::Sha256,
                    master_secret: &unhex(secret),
                    master_salt: &unhex(salt),
                    id_context: id_context.as_deref(),
                    sender_id: &unhex(sender),
                    recipient_id: &unhex(recipient),
                },
                stored.parse().expect("a number"),
            )?;
            let node = Node {
                context,
                sent: HashMap::new(),
                received: HashMap::new(),
            };
            self.nodes.insert(words[1].into(), node);
            return Ok("ok".into());
        }
        let Node {
            context,
            sent,
            received,
        } = self.nodes.get_mut(words[1]).expect("a node that started");
        match words[..] {
            ["reserve", _, count] => {
                let number = context.reserve(count.parse().expect("a number"))?;
                Ok(number.to_string())
            }
            ["stored", _, number] => {
                context.stored(number.parse().expect("a number"));
                Ok("ok".into())
            }
            ["protect-request", _, slot, message, outer] => {
                let (protected, exchange) = context.protect_request(
                    &Message::read(&unhex(message))?,
                    Options::read(&unhex(outer))?,
                    out,
                )?;
                sent.insert(slot.into(), exchange);
                Ok(hex(protected.encoded()))
            }
            ["verify-request", _, slot, message] => {
                let message = unhex(message);
                match context.verify_request(&Message::read(&message)?, out)? {
                    Received::Accepted(message, origin) => {
                        received.insert(slot.into(), Request::Accepted(origin));
                        Ok(format!("accepted {}", hex(message.encoded())))
                    }
                    Received::Unproven(unproven) => {
                        received.insert(slot.into(), Request::Unproven(unproven));
                        Ok("unproven".into())
                    }
                }
            }
            ["protect-response", _, slot, message] => {
                let Some(Request::Accepted(origin)) = received.get(slot) else {
                    panic!("no request was accepted in this slot: {line}");
                };
                let message = unhex(message);
                let protected = context.protect_response(origin, &Message::read(&message)?, out)?;
                Ok(hex(protected.encoded()))
            }
            ["challenge", _, slot] => {
                let Some(Request::Unproven(unproven)) = received.get(slot) else {
                    panic!("no request is unproven in this slot: {line}");
                };
                Ok(hex(context.challenge(unproven, out)?.encoded()))
            }
            ["verify-response", _, slot, message] => {
                let exchange = sent.get_mut(slot).expect("a request was sent");
                let message = unhex(message);
                let accepted = context.verify_response(exchange, &Message::read(&message)?, out)?;
                Ok(format!("accepted {}", hex(accepted.encoded())))
            }
            _ => panic!("not a step of a story: {line}"),
        }
    }
}
