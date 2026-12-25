// SPDX-License-Identifier: MIT OR Apache-2.0

//! One node, a partner that holds the right key and sends what it likes, and an
//! application that calls everything at the wrong time. The partner puts any header
//! in front of its messages, answers twice, late, or something that nobody has asked,
//! and turns up at any address.

use nona_coap::{Code, Datagram, Kind, Message, Options, Token, Writer, option};
use nona_oscore::{Aead, Context, Exchange, Hash, Origin, Parameters, Received, Unproven};
use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

/// One node and its odd partner.
pub struct Oddities {
    random: Random,
    story: Story,
    time: u64,
    key: u32,
    /// The number with which the node has to be started again, and the key for which it
    /// was to be stored.
    storage: u64,
    keys: u64,
    partner: Context,
    /// The requests of the node that the partner has got, with their headers.
    asked: Vec<(Origin, Header)>,
    unproven: Vec<(Unproven, Header)>,
    /// The requests of the partner, to learn the values of challenges.
    asking: Vec<Exchange>,
    /// Headers that have been seen: message IDs and tokens.
    ids: Vec<u16>,
    tokens: Vec<Token>,
    /// Everything that the partner has sent.
    sent: Vec<Vec<u8>>,
    tickets: u64,
    follows: u64,
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
}

/// Message ID and token.
type Header = (u16, Token);

fn context(key: u32, ids: [u8; 2], stored: u64) -> Context {
    let secret = unhex(&format!("{key:032x}"));
    let parameters = Parameters {
        aead: Aead::AesCcm16_64_128,
        hash: Hash::Sha256,
        master_secret: &secret,
        master_salt: b"",
        id_context: None,
        sender_id: &ids[..1],
        recipient_id: &ids[1..],
    };
    let mut context = Context::start(&parameters, stored).expect("good parameters");
    let number = context.reserve(10_000).expect("a new key");
    context.stored(number);
    context
}

impl Oddities {
    /// Lets this many odd things happen to a node.
    pub fn new(seed: u64, steps: usize) -> Self {
        Self::with(Random::new(seed), steps)
    }

    /// The same with choices that somebody else may have made.
    pub fn with(mut random: Random, steps: usize) -> Self {
        let key = random.number() as u32;
        let storage = *random.choose(&[0, 0, 0, 100, 70_000, (1 << 20) - 30]);
        let mut oddities = Oddities {
            partner: context(key, [2, 1], random.below(3) as u64 * 50),
            random,
            story: Story::default(),
            time: 0,
            key,
            storage,
            keys: 0,
            asked: Vec::new(),
            unproven: Vec::new(),
            asking: Vec::new(),
            ids: vec![0],
            tokens: vec![Token::default()],
            sent: Vec::new(),
            tickets: 0,
            follows: 0,
            log: Vec::new(),
        };
        oddities.start();
        for _ in 0..steps {
            oddities.next();
        }
        oddities
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    fn start(&mut self) {
        let address = *self.random.choose(&["0a", "0a", "none"]);
        let (id, places) = (self.random.number() as u16, [0, 1, 2, 3, 3, 3]);
        let places = *self.random.choose(&places);
        let tokens = *self.random.choose(&["known", "any"]);
        let (key, storage) = (self.key, self.storage);
        self.step(format!(
            "peer n {key:032x} - none 01 02 {storage} {address} {id:04x} {places} {tokens}"
        ));
        self.keys = 0;
        (self.tickets, self.follows) = (0, 0);
        self.poll();
    }

    fn poll(&mut self) {
        for _ in 0..1 + self.random.below(6) {
            let (time, random) = (self.time, self.random.number() as u32);
            let result = self.step(format!("poll n {time} {random}"));
            let words: Vec<&str> = result.split(' ').collect();
            match words[..] {
                ["send", _, datagram] => self.hear(&unhex(datagram)),
                ["store", number, key] => {
                    self.storage = number.parse().unwrap();
                    self.keys = key.parse().unwrap();
                    // The storage can be slow, or have only a part of it so far.
                    let missing = match self.random.below(8) {
                        0 => continue,
                        1 | 2 => 97,
                        _ => 0,
                    };
                    self.step(format!("stored n {} {key}", self.storage - missing));
                }
                ["wait", time] if self.random.one_in(8) => {
                    let time: u64 = time.parse().unwrap();
                    self.time = time - self.random.below(2) as u64;
                }
                ["wait", _] | ["idle"] if !self.random.one_in(4) => return,
                _ => {}
            }
        }
    }

    /// The partner gets a datagram from the node.
    fn hear(&mut self, datagram: &[u8]) {
        let read = Datagram::read(datagram).expect("a datagram");
        self.ids.push(read.id);
        self.tokens.push(read.token);
        let (mut buffer, mut out) = ([0; 1200], [0; 1200]);
        let message = read.message(&mut buffer).expect("it fits");
        if read.code.is_request() {
            match self.partner.verify_request(&message, &mut out) {
                Ok(Received::Accepted(_, origin)) => {
                    self.asked.push((origin, (read.id, read.token)))
                }
                Ok(Received::Unproven(unproven)) => {
                    self.unproven.push((unproven, (read.id, read.token)));
                }
                Err(_) => {}
            }
        } else if read.code != Code::EMPTY {
            for exchange in &mut self.asking {
                // Whatever fits to one of its requests.
                _ = self.partner.verify_response(exchange, &message, &mut out);
            }
        }
    }

    fn next(&mut self) {
        if self.random.one_in(8) {
            self.step("health n".into());
        }
        match self.random.below(100) {
            96 | 97 if !self.random.one_in(4) => self.request(),
            0..=29 => self.request(),
            30..=54 => self.answer(),
            55..=59 => self.empty(),
            60..=66 => {
                let newest = self.sent.len().saturating_sub(4);
                let from = if self.random.one_in(2) { newest } else { 0 };
                let place = from + self.random.below(self.sent.len() - from + 1);
                if let Some(datagram) = self.sent.get(place) {
                    let mut datagram = datagram.clone();
                    // Everybody can change what stands outside the protection.
                    if self.random.one_in(3)
                        && let Some(byte) = datagram.get_mut(self.random.below(5))
                    {
                        *byte ^= *self.random.choose(&[1, 0x10]);
                    }
                    self.arrives(datagram);
                }
            }
            67..=74 => {
                let content = self.content(false);
                self.step(format!("ask n {}", hex(&content)));
            }
            75..=85 => {
                let ticket = self
                    .tickets
                    .saturating_sub(self.random.below(12) as u64 / 9);
                let (topic, content) = (self.random.below(3), self.content(true));
                self.step(format!("answer n {ticket} {topic} {}", hex(&content)));
            }
            86..=93 => {
                let (topic, content) = (self.random.below(3), self.content(true));
                self.step(format!("tell n {topic} {}", hex(&content)));
            }
            94 if self.random.one_in(2) => {
                self.step("give-up n".into());
            }
            94 => {
                let follow = self.follows.saturating_sub(self.random.below(3) as u64);
                self.step(format!("forget n {follow}"));
            }
            95 if self.random.one_in(2) => {
                // Only what was asked for can be stored, but maybe it was for the last key.
                let number = self.storage.saturating_sub(self.random.below(120) as u64);
                let key = self.keys.saturating_sub(self.random.below(3) as u64 / 2);
                self.step(format!("stored n {number} {key}"));
            }
            95 => {
                let address = *self.random.choose(&["0a", "0a", "0c", "0d", "none"]);
                self.step(format!("address n {address}"));
            }
            96 => {
                // The partner may not have heard of the new key yet.
                self.key = self.key.wrapping_add(1);
                self.storage = *self.random.choose(&[0, 0, 300]);
                let (key, storage) = (self.key, self.storage);
                self.step(format!("rekey n {key:032x} - none 01 02 {storage}"));
                if self.random.one_in(2) {
                    let from = *self.random.choose(&["0a", "0c", "0d"]);
                    self.step(format!("came-from n {from}"));
                }
                if self.random.one_in(2) {
                    self.partner = context(key, [2, 1], 0);
                }
            }
            97 => self.start(),
            _ => {
                let much = [
                    1,
                    999,
                    1_000,
                    2_000,
                    9_999,
                    10_000,
                    30_000,
                    45_001,
                    75_000,
                    1 << 62,
                ];
                let time = *self.random.choose(&much);
                self.time = self.time.saturating_add(time);
            }
        }
        if !self.random.one_in(5) {
            self.poll();
        }
        self.time = self.time.saturating_add(self.random.below(300) as u64);
    }

    /// A datagram of the partner arrives.
    fn arrives(&mut self, datagram: Vec<u8>) {
        let (time, random) = (self.time, self.random.number() as u32);
        let from = self.random.choose(&["0a", "0a", "0a", "0c", "0d"]);
        self.step(format!("belongs n {from} {}", hex(&datagram)));
        let line = format!("receive n {time} {random} {from} {}", hex(&datagram));
        let result = self.step(line);
        let words: Vec<&str> = result.split(' ').collect();
        match words[..] {
            ["request", ticket, request] => {
                self.tickets = ticket.parse().unwrap();
                // Most applications know what to do with it.
                if !self.random.one_in(3) {
                    let request = unhex(request);
                    let request = Message::read(&request).expect("a message");
                    let mut options = vec![(option::OBSERVE, Vec::new())];
                    options.retain(|_| request.option(option::OBSERVE) == Some(b""));
                    let answer = hex(&write(Code::CONTENT, options, b"well"));
                    let topic = self.random.below(3);
                    self.step(format!("answer n {ticket} {topic} {answer}"));
                }
            }
            ["follow", follow, _] => self.follows = follow.parse().unwrap(),
            _ => {}
        }
        self.sent.push(datagram);
    }

    fn id(&mut self) -> u16 {
        match self.random.below(3) {
            0 => self.random.below(4) as u16,
            _ => *self
                .random
                .choose(&self.ids[self.ids.len().saturating_sub(4)..]),
        }
    }

    fn token(&mut self) -> Token {
        match self.random.below(8) {
            0 => {
                let size = self.random.below(9);
                Token::new(&self.random.bytes(size)).expect("it is short")
            }
            _ => *self
                .random
                .choose(&self.tokens[self.tokens.len().saturating_sub(5)..]),
        }
    }

    /// Puts a header in front of a protected message and sends it. It is the right one
    /// most of the time.
    fn wrap(&mut self, kinds: &[Kind], protected: &[u8], right: Option<Header>) {
        let kind = *self.random.choose(kinds);
        let (id, token) = match right {
            Some(right) if !self.random.one_in(6) => right,
            _ => (self.id(), self.token()),
        };
        let message = Message::read(protected).expect("a message");
        let mut buffer = [0; 1300];
        let mut datagram = match Datagram::write(kind, id, token, &message, &mut buffer) {
            Ok(datagram) => datagram.to_vec(),
            Err(_) => return, // it is too long
        };
        if self.random.one_in(25) {
            self.random.damage(&mut datagram);
        }
        self.arrives(datagram);
    }

    fn request(&mut self) {
        let mut content = self.content(false);
        // Mostly the partner knows how to behave after a challenge.
        let echo = self.partner.echo().to_vec();
        if !echo.is_empty() && self.random.one_in(2) {
            content = write(Code::GET, vec![(option::ECHO, echo)], b"");
        }
        let request = Message::read(&content).expect("a message");
        let mut out = [0; 1300];
        let protected = self
            .partner
            .protect_request(&request, Options::default(), &mut out);
        if let Ok((protected, exchange)) = protected {
            let protected = protected.encoded().to_vec();
            self.asking.push(exchange);
            let start = self.asking.len().saturating_sub(4);
            self.asking.drain(..start);
            let con = Kind::Confirmable;
            self.wrap(&[con, con, con, Kind::NotConfirmable], &protected, None);
        }
    }

    /// An answer, a notification or a challenge for something that the node has asked,
    /// a long time ago maybe.
    fn answer(&mut self) {
        let mut out = [0; 1300];
        let content = self.content(true);
        let (protected, header) = if self.random.one_in(4) && !self.unproven.is_empty() {
            let (unproven, header) = self.unproven.last().expect("there is one");
            (self.partner.challenge(unproven, &mut out), *header)
        } else {
            let newest = self.asked.len().saturating_sub(1 + self.random.below(3));
            let Some((origin, header)) = self.asked.get(newest) else {
                return;
            };
            let content = Message::read(&content).expect("a message");
            let protected = self.partner.protect_response(origin, &content, &mut out);
            (protected, *header)
        };
        if let Ok(protected) = protected {
            let protected = protected.encoded().to_vec();
            let kinds = [
                Kind::Confirmable,
                Kind::NotConfirmable,
                Kind::Acknowledgement,
            ];
            self.wrap(&kinds, &protected, Some(header));
        }
    }

    /// An acknowledgement, a reset or a ping about anything.
    fn empty(&mut self) {
        let kinds = [Kind::Acknowledgement, Kind::Reset, Kind::Confirmable];
        let (kind, id) = (*self.random.choose(&kinds), self.id());
        self.arrives(Datagram::empty(kind, id).to_vec());
    }

    /// Something to be protected, by the node or by the partner. It is always a
    /// message, but not always one that may be protected.
    fn content(&mut self, is_response: bool) -> Vec<u8> {
        let codes = match is_response {
            true => [0x45, 0x45, 0x44, 0x5f, 0x81, 0x84, 0xa0],
            false => [1, 1, 2, 3, 5, 6, 7],
        };
        let code = match self.random.below(25) {
            0 => self.random.number() as u8,
            _ => *self.random.choose(&codes),
        };
        let mut options = Vec::new();
        let mut maybe = |random: &mut Random, odds: usize, number: u16, values: &[&[u8]]| {
            if random.one_in(odds) {
                options.push((number, random.choose(values).to_vec()));
            }
        };
        let random = &mut self.random;
        maybe(random, 40, option::URI_HOST, &[b"x"]);
        maybe(random, 6, option::ETAG, &[b"tag"]);
        let observes: [&[u8]; 6] = [b"", b"", b"", b"", b"\x01", b"\x00"];
        maybe(random, 2, option::OBSERVE, &observes);
        maybe(random, 60, option::OBSERVE, &observes);
        maybe(random, 4, option::URI_PATH, &[b"path", b""]);
        let ages: [&[u8]; 5] = [
            b"",
            b"\x05",
            b"\x00\x00\x00\x07",
            b"\xff\xff\xff\xff",
            b"\x01\x00\x00\x00\x00",
        ];
        maybe(random, 3, option::MAX_AGE, &ages);
        maybe(random, 40, option::MAX_AGE, &ages);
        let echoes: [&[u8]; 5] = [b"8 bytes!", b"longer than that", b"\x64", b"", &[7; 41]];
        maybe(random, 9, option::ECHO, &echoes);
        maybe(random, 90, option::ECHO, &echoes);
        maybe(random, 6, option::REQUEST_TAG, &[b"\x01", b"another one"]);
        maybe(random, 9, 2000, &[&[1; 13], &[1; 300]]);
        let size = match random.below(20) {
            0 => 1_000 + random.below(130),
            _ => random.below(12),
        };
        let payload = random.bytes(size);
        write(Code(code), options, &payload)
    }
}

/// The options come in the order of their numbers.
fn write(code: Code, options: Vec<(u16, Vec<u8>)>, payload: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0; 2000];
    let mut writer = Writer::new(&mut buffer, code);
    for (number, value) in options {
        writer.option(number, &value);
    }
    writer.payload(payload);
    writer.finish().expect("it fits").encoded().to_vec()
}
