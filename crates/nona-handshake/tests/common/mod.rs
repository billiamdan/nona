// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runs the notation of `spec/vectors/README.md` for `02-handshake.txt`.

use std::collections::HashMap;

use nona_handshake::head::{self, Head, Store, Ticket};
use nona_handshake::node::{self, Node, Settings};
use nona_handshake::{Addresses, Key, Pair, Refusal, Session};
use nona_peer::{Health, Moment};
use nona_testkit::{hex, unhex};

/// The nodes and Heads of one story. The addresses in the stories have one byte.
#[derive(Default)]
pub struct Story {
    nodes: HashMap<String, Node<u8>>,
    heads: HashMap<String, (Head<u8>, HashMap<u64, Ticket>)>,
}

const BAD_PARAMETER: Refusal = Refusal::Handshake(nona_edhoc::Refusal::BadParameter);

/// C has no more bits for it either.
fn node_of(word: &str) -> u32 {
    word.parse().expect("a number of 32 bits")
}

fn number(word: &str) -> u64 {
    word.parse().expect("a number")
}

/// A time in milliseconds, for which 0 stands for never.
fn time(word: &str) -> Option<u64> {
    Some(number(word)).filter(|&time| time > 0)
}

/// `None` if it says so.
fn address(word: &str) -> Option<u8> {
    (word != "none").then(|| unhex(word)[0])
}

/// The one that somebody has stated, the one seen last, and the other one.
fn addresses(words: [&str; 3]) -> Addresses<u8> {
    let [given, seen, other] = words.map(address);
    Addresses { given, seen, other }
}

fn is_yes(word: &str) -> bool {
    match word {
        "yes" => true,
        "no" => false,
        _ => panic!("neither yes nor no: {word}"),
    }
}

/// Random bytes, of which there have to be exactly so many.
fn bytes<const N: usize>(word: &str) -> [u8; N] {
    unhex(word).try_into().expect("the right size")
}

fn key(name: &str, secret: &str) -> Result<Key, Refusal> {
    Key::new(&unhex(name), &unhex(secret)).ok_or(BAD_PARAMETER)
}

fn moment(now: &str, random: &str) -> Moment {
    Moment {
        now: number(now),
        random: random.parse().expect("a number of 32 bits"),
    }
}

/// How a session goes, in the seven words that `health` gives in `02-transport.txt`.
fn with_health<T>(words: &[&str], f: impl FnOnce(Option<&Health<'_, u8>>) -> T) -> T {
    let &[id, accepted, given_up, worn, open, seen, other] = words else {
        assert_eq!(words, ["none"], "not a session");
        return f(None);
    };
    // Each of these words says more than the one before.
    let place = |word: &str, words: &[&str]| words.iter().position(|w| *w == word);
    let worn = place(worn, &["fresh", "half-worn", "worn-out"]).expect("how worn it is");
    let open = place(open, &["quiet", "open", "asking", "promised"]).expect("what is open");
    f(Some(&Health {
        recipient_id: &unhex(id),
        accepted: number(accepted),
        given_up: number(given_up),
        is_half_worn: worn >= 1,
        is_worn_out: worn >= 2,
        is_open: open >= 1,
        is_asking: open >= 2,
        is_promised: open >= 3,
        seen: address(seen),
        other: address(other),
    }))
}

fn show_key(key: &Key) -> String {
    format!("{} {}", hex(key.name()), hex(key.secret()))
}

fn show_session(session: &Session<u8>) -> String {
    let parameters = session.parameters();
    format!(
        "{} {} {} {} {:02x}",
        hex(parameters.master_secret),
        hex(parameters.master_salt),
        hex(parameters.sender_id),
        hex(parameters.recipient_id),
        session.address()
    )
}

impl Story {
    /// Does what one line says, and returns what comes out.
    pub fn run(&mut self, line: &str) -> String {
        match self.try_run(line) {
            Ok(result) => result,
            Err(Refusal::Unreadable(unreadable)) => format!("unreadable {}", unreadable.name()),
            Err(refusal) => format!("refused {}", refusal.name()),
        }
    }

    fn try_run(&mut self, line: &str) -> Result<String, Refusal> {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            [
                "node",
                name,
                given,
                seen,
                before,
                own,
                other,
                session,
                silence,
            ] => {
                let settings = Settings {
                    longest_session: time(session),
                    longest_silence: time(silence),
                };
                let pair = Pair::new(&unhex(own), &unhex(other))?;
                let node = Node::new(pair, addresses([given, seen, before]), settings);
                self.nodes.insert(name.into(), node);
                Ok("ok".into())
            }
            ["head", name, places] => {
                let head = Head::new(number(places) as usize);
                self.heads.insert(name.into(), (head, HashMap::new()));
                Ok("ok".into())
            }
            [command, name, ..] if command.starts_with("node-") => {
                run_node(self.nodes.get_mut(name).expect("a node"), &words)
            }
            [_, name, ..] => {
                let (head, tickets) = self.heads.get_mut(name).expect("a Head");
                run_head(head, tickets, &words)
            }
            _ => panic!("not a step of a story: {line}"),
        }
    }
}

fn run_node(node: &mut Node<u8>, words: &[&str]) -> Result<String, Refusal> {
    match *words {
        ["node-poll", _, now, random, ref health @ ..] => {
            return Ok(with_health(health, |health| {
                match node.poll(moment(now, random), health) {
                    node::Due::Send(to, datagram) => format!("send {to:02x} {}", hex(datagram)),
                    node::Due::Begin => "begin".into(),
                    node::Due::Ask => "ask".into(),
                    node::Due::Store => "store".into(),
                    node::Due::Wait(time) => format!("wait {time}"),
                    node::Due::Idle => "idle".into(),
                }
            }));
        }
        ["node-begin", _, name, secret, id, random] => {
            // What the caller can only do wrong here is checked before the node's own state.
            let key = key(name, secret);
            node.begin(key?, &unhex(id), &mut bytes(random))?;
        }
        ["node-receive", _, now, from, datagram] => {
            let from = address(from).expect("an address");
            return Ok(match node.receive(number(now), from, &unhex(datagram))? {
                node::Received::Finished(key, session) => {
                    format!("finished {} {}", show_key(&key), show_session(&session))
                }
                node::Received::Nothing => "nothing".into(),
            });
        }
        ["node-stored", _, now, answer] => node.stored(number(now), is_yes(answer)),
        ["node-asked", _] => node.asked(),
        ["node-address", _, place] => node.set_address(address(place)),
        ["node-may-ask", _] => return Ok(if node.may_ask() { "yes" } else { "no" }.into()),
        _ => panic!("not a step of a story: {words:?}"),
    }
    Ok("ok".into())
}

fn run_head(
    head: &mut Head<u8>,
    tickets: &mut HashMap<u64, Ticket>,
    words: &[&str],
) -> Result<String, Refusal> {
    let mut show = |store: Store<'_>| {
        tickets.insert(store.ticket.number(), store.ticket);
        let older = store.older.map(|key| show_key(key) + " ");
        let (node, ticket) = (store.node, store.ticket.number());
        let keys = older.unwrap_or_default() + &show_key(store.newer);
        format!("store {node} {ticket} {keys}")
    };
    match *words {
        [
            "head-add",
            _,
            node,
            given,
            seen,
            before,
            own,
            other,
            ref keys @ ..,
        ] => {
            let (older, newer) = match *keys {
                [name, secret] => (None, key(name, secret)?),
                [name, secret, next, next_secret] => {
                    (Some(key(name, secret)?), key(next, next_secret)?)
                }
                _ => panic!("one or two keys: {words:?}"),
            };
            let pair = Pair::new(&unhex(own), &unhex(other))?;
            let known = addresses([given, seen, before]);
            head.add(node_of(node), pair, older, newer, known)?;
        }
        ["head-address", _, node, place] => head.set_address(node_of(node), address(place)),
        ["head-remove", _, node] => head.remove(node_of(node)),
        ["head-health", _, now, node, ref health @ ..] => with_health(health, |health| {
            let health = health.expect("a session");
            head.look_at(number(now), node_of(node), health);
        }),
        ["head-receive", _, now, from, datagram, random] => {
            let from = address(from).expect("an address");
            let datagram = unhex(datagram);
            return Ok(
                match head.receive(number(now), from, &datagram, &mut bytes(random))? {
                    head::Received::Store(store) => show(store),
                    head::Received::Nothing => "nothing".into(),
                },
            );
        }
        ["head-stored", _, now, node, ticket, answer] => {
            // A program cannot make up a ticket here, as it can in C.
            let ticket = tickets.get(&number(ticket));
            let (now, node) = (number(now), node_of(node));
            let session = ticket.and_then(|&t| head.stored(now, node, t, is_yes(answer)));
            return Ok(match session {
                Some(session) => format!("session {}", show_session(&session)),
                None => "nothing".into(),
            });
        }
        ["head-poll", _, now] => {
            return Ok(match head.poll(number(now)) {
                head::Due::Send(to, datagram) => format!("send {to:02x} {}", hex(datagram)),
                head::Due::Store(store) => show(store),
                head::Due::Renew(node) => format!("renew {node}"),
                head::Due::Wait(time) => format!("wait {time}"),
                head::Due::Idle => "idle".into(),
            });
        }
        _ => panic!("not a step of a story: {words:?}"),
    }
    Ok("ok".into())
}
