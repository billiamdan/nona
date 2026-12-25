// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runs the notation of `spec/vectors/README.md` for `02-transport.txt`.

use std::collections::HashMap;

use nona_coap::{Message, Unreadable};
use nona_oscore::{Aead, Context, Hash, Parameters};
use nona_peer::{Due, Follow, Key, Moment, Peer, Received, Refusal, Ticket, Tokens, Told};
use nona_testkit::{hex, unhex};

/// Room for the longest datagram.
const ROOM: usize = 1152;

/// The nodes of one story.
#[derive(Default)]
pub struct Story {
    nodes: HashMap<String, Node>,
}

struct Node {
    /// The addresses in the stories have one byte.
    peer: Peer<u8>,
    keys: HashMap<u64, Key>,
    tickets: HashMap<u64, Ticket>,
    follows: HashMap<u64, Follow>,
}

enum No {
    Refused(Refusal),
    Unreadable(Unreadable),
}

impl From<Refusal> for No {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Unreadable(unreadable) => No::Unreadable(unreadable),
            other => No::Refused(other),
        }
    }
}

impl From<Unreadable> for No {
    fn from(unreadable: Unreadable) -> Self {
        No::Unreadable(unreadable)
    }
}

/// C has no more bits for it either.
fn topic_of(word: &str) -> u32 {
    word.parse().expect("a number of 32 bits")
}

fn number(word: &str) -> u64 {
    word.parse().expect("a number")
}

/// `None` if it says so.
fn address(word: &str) -> Option<u8> {
    (word != "none").then(|| unhex(word)[0])
}

fn context(words: &[&str]) -> Result<Context, No> {
    let &[secret, salt, id_context, sender, recipient, stored] = words else {
        panic!("not a context: {words:?}");
    };
    let id_context = (id_context != "none").then(|| unhex(id_context));
    let parameters = Parameters {
        aead: Aead::AesCcm16_64_128,
        hash: Hash::Sha256,
        master_secret: &unhex(secret),
        master_salt: &unhex(salt),
        id_context: id_context.as_deref(),
        sender_id: &unhex(sender),
        recipient_id: &unhex(recipient),
    };
    Context::start(&parameters, number(stored))
        .map_err(|refusal| No::Refused(Refusal::Protection(refusal)))
}

impl Story {
    /// Does what one line says, and returns what comes out.
    pub fn run(&mut self, line: &str) -> String {
        match self.try_run(line) {
            Ok(result) => result,
            Err(No::Refused(refusal)) => format!("refused {}", refusal.name()),
            Err(No::Unreadable(unreadable)) => format!("unreadable {}", unreadable.name()),
        }
    }

    fn try_run(&mut self, line: &str) -> Result<String, No> {
        let words: Vec<&str> = line.split(' ').collect();
        if let ["peer", name, parameters @ .., place, id, places, tokens] = &words[..] {
            self.nodes.remove(*name);
            let node = Node {
                peer: Peer::new(
                    context(parameters)?,
                    address(place),
                    u16::from_str_radix(id, 16).expect("a message ID"),
                    number(places) as usize,
                    match *tokens {
                        "known" => Tokens::Known,
                        "any" => Tokens::Any,
                        _ => panic!("not a kind of tokens: {tokens}"),
                    },
                ),
                keys: HashMap::new(),
                tickets: HashMap::new(),
                follows: HashMap::new(),
            };
            self.nodes.insert((*name).into(), node);
            return Ok("ok".into());
        }
        let node = self.nodes.get_mut(words[1]).expect("a node that started");
        node.run(&words)
    }
}

impl Node {
    fn run(&mut self, words: &[&str]) -> Result<String, No> {
        let peer = &mut self.peer;
        match *words {
            ["stored", _, stored, key] => {
                if let Some(key) = self.keys.get(&number(key)) {
                    peer.stored(*key, number(stored));
                }
            }
            ["address", _, place] => peer.set_address(address(place)),
            ["give-up", _] => peer.give_up(),
            ["belongs", _, from, datagram] => {
                let from = address(from).expect("an address");
                let is_for = peer.is_for(from, &unhex(datagram));
                return Ok(if is_for { "yes" } else { "no" }.into());
            }
            ["health", _] => {
                let health = peer.health();
                return Ok(format!(
                    "{} {} {} {} {} {} {}",
                    hex(health.recipient_id),
                    health.accepted,
                    health.given_up,
                    if health.is_worn_out {
                        "worn-out"
                    } else if health.is_half_worn {
                        "half-worn"
                    } else {
                        "fresh"
                    },
                    match (health.is_promised, health.is_asking, health.is_open) {
                        (true, ..) => "promised",
                        (_, true, _) => "asking",
                        (.., true) => "open",
                        _ => "quiet",
                    },
                    health.seen.map_or("none".into(), |seen| hex(&[seen])),
                    health.other.map_or("none".into(), |other| hex(&[other])),
                ));
            }
            ["rekey", _, ref parameters @ ..] => peer.replace_key(context(parameters)?),
            ["came-from", _, from] => peer.came_from(address(from).expect("an address")),
            ["ask", _, message] => peer.ask(&Message::read(&unhex(message))?)?,
            ["answer", _, ticket, topic, message] => {
                let message = unhex(message);
                let message = Message::read(&message)?;
                // An application cannot make up a ticket here, as it can in C.
                let ticket = self.tickets.get(&number(ticket)).ok_or(Refusal::Gone)?;
                peer.answer(*ticket, topic_of(topic), &message)?;
            }
            ["tell", _, topic, message] => {
                let told = peer.tell(topic_of(topic), &Message::read(&unhex(message))?)?;
                return Ok(match told {
                    Told::Sent => "sent".into(),
                    Told::Later => "later".into(),
                    Told::Nobody => "nobody".into(),
                });
            }
            ["forget", _, follow] => {
                if let Some(follow) = self.follows.get(&number(follow)) {
                    peer.forget(*follow);
                }
            }
            ["receive", _, now, random, from, datagram] => {
                let moment = moment(now, random);
                let mut out = [0; ROOM];
                let datagram = unhex(datagram);
                let from = address(from).expect("an address");
                let received = peer.receive(moment, from, &datagram, &mut out)?;
                return Ok(self.describe(received));
            }
            ["poll", _, now, random] => {
                return Ok(match peer.poll(moment(now, random)) {
                    Due::Send(to, datagram) => format!("send {to:02x} {}", hex(datagram)),
                    Due::Store(key, stored) => {
                        self.keys.insert(key.number(), key);
                        format!("store {stored} {}", key.number())
                    }
                    Due::NoAnswer => "no-answer".into(),
                    Due::Behind(topic) => format!("behind {topic}"),
                    Due::Silent(follow) => format!("silent {}", follow.number()),
                    Due::Wait(time) => format!("wait {time}"),
                    Due::Idle => "idle".into(),
                });
            }
            _ => panic!("not a step of a story: {words:?}"),
        }
        Ok("ok".into())
    }

    fn describe(&mut self, received: Received<'_>) -> String {
        let shown = |message: Message<'_>| hex(message.encoded());
        match received {
            Received::Request(ticket, message) => {
                self.tickets.insert(ticket.number(), ticket);
                format!("request {} {}", ticket.number(), shown(message))
            }
            Received::Answer(message) => format!("answer {}", shown(message)),
            Received::Follow(follow, message) => {
                self.follows.insert(follow.number(), follow);
                format!("follow {} {}", follow.number(), shown(message))
            }
            Received::News(follow, message) => {
                format!("news {} {}", follow.number(), shown(message))
            }
            Received::End(follow, message) => format!("end {} {}", follow.number(), shown(message)),
            Received::Restarted => "restarted".into(),
            Received::Nothing => "nothing".into(),
        }
    }
}

fn moment(now: &str, random: &str) -> Moment {
    Moment {
        now: number(now),
        random: random.parse().expect("a number of 32 bits"),
    }
}
