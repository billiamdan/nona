// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runs the notation of `spec/vectors/README.md` for `02-edhoc.txt`.

use std::collections::HashMap;

use nona_edhoc::{Credentials, Finished, Got1, Got3, Message3, Refusal};
use nona_edhoc::{Sent1, Sent2, Sent3, SharedKey, Suite};
use nona_testkit::{hex, unhex};

const SUITE: Suite = Suite::Suite2;

/// The nodes of one story, each with what it waits for. Messages 1 and 2 are kept until they
/// have an answer. If the first try is refused, the next one takes them again.
#[derive(Default)]
pub struct Story {
    nodes: HashMap<String, Node>,
}

enum Node {
    Sent1(Sent1, Option<Vec<u8>>),
    Sent3(Sent3),
    Got1(Vec<u8>),
    Sent2(Sent2, Option<Message3>),
    Got3(Option<Got3>),
    Finished(Finished),
}

impl Story {
    /// Does what one line says, and returns what comes out.
    pub fn run(&mut self, line: &str) -> String {
        self.try_run(line)
            .unwrap_or_else(|refusal| format!("refused {}", refusal.name()))
    }

    fn try_run(&mut self, line: &str) -> Result<String, Refusal> {
        let words: Vec<&str> = line.split(' ').collect();
        let mut out = [0; Suite::MAX_MESSAGE_SIZE];
        let (name, before) = (words[1], self.nodes.get_mut(words[1]));
        let wants = |id: &[u8]| format!("wants {}", hex(id));
        let (after, result) = match (&words[..], before) {
            (["begin", _, id, random], _) => {
                let (node, message) = Sent1::new(SUITE, &unhex(id), &unhex(random), &mut out)?;
                (Node::Sent1(node, None), hex(message))
            }
            (["message-1", _, message], _) => {
                let message = unhex(message);
                let result = wants(Got1::new(SUITE, &message)?.other_id());
                (Node::Got1(message), result)
            }
            (["answer-1", _, id, random], Some(Node::Got1(message))) => {
                let node = Got1::new(SUITE, message)?;
                let (node, message) = node.answer(&unhex(id), &unhex(random), &mut out)?;
                (Node::Sent2(node, None), hex(message))
            }
            (["message-2", _, message], Some(Node::Sent1(node, slot @ None))) => {
                let message = unhex(message);
                let result = wants(node.receive(&message)?.other_id());
                *slot = Some(message);
                return Ok(result);
            }
            (["answer-2", _, name, secret, one, other], Some(Node::Sent1(node, Some(message)))) => {
                let shared = SharedKey {
                    name: &unhex(name),
                    secret: &unhex(secret),
                };
                let (one, other) = (unhex(one), unhex(other));
                let credentials = Credentials::new(&one, &other)?;
                let node = node.receive(message)?;
                let (node, message) = node.answer(&shared, &credentials, &mut out)?;
                (Node::Sent3(node), hex(message))
            }
            (["message-3", _, message], Some(Node::Sent2(node, slot))) => {
                let message = node.read(&unhex(message))?;
                let result = format!("names {}", hex(message.name()));
                *slot = Some(message);
                return Ok(result);
            }
            (["accept-3", _, name, secret, one, other], Some(Node::Sent2(node, Some(message)))) => {
                let shared = SharedKey {
                    name: &unhex(name),
                    secret: &unhex(secret),
                };
                let (one, other) = (unhex(one), unhex(other));
                let credentials = Credentials::new(&one, &other)?;
                let node = node.accept(message, &shared, &credentials)?;
                (Node::Got3(Some(node)), "ok".into())
            }
            (["answer-3", _], Some(Node::Got3(node))) => {
                let node = node.take().expect("this answer is never refused");
                let (node, message) = node.answer(&mut out)?;
                (Node::Finished(node), hex(message))
            }
            (["message-4", _, message], Some(Node::Sent3(node))) => {
                let node = node.receive(&unhex(message))?;
                (Node::Finished(node), "ok".into())
            }
            (["export", _, label, context, size], Some(Node::Finished(node))) => {
                let mut output = vec![0; size.parse().expect("a number")];
                let label = label.parse().expect("a number");
                node.export(label, &unhex(context), &mut output)?;
                return Ok(hex(&output));
            }
            _ => panic!("not what this node can do now: {line}"),
        };
        self.nodes.insert(name.into(), after);
        Ok(result)
    }
}
