// SPDX-License-Identifier: MIT OR Apache-2.0

//! One node, and a partner that holds the right keys and sends what it should
//! not: content that is no message, wrong codes, forbidden options, odd forms of
//! the OSCORE option. The library refuses to protect such things, so the partner
//! protects them by itself, in the plainest way.

use nona_cbor::Writer as CborWriter;
use nona_coap::{Code, Message, Writer, option};
use nona_oscore::{Aead, Hash};
use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

const AEAD: Aead = Aead::AesCcm16_64_128;
const SLOTS: usize = 4;

/// One node and its odd partner.
pub struct Oddities {
    random: Random,
    story: Story,
    partner: Partner,
    /// The number with which the node started.
    start: u64,
    /// The number of the last request that the partner sent.
    number: u64,
    /// The numbers of the requests that the node has sent, by slot.
    asked: [Option<u64>; SLOTS],
    /// Whether the node has accepted the request in the slot.
    received: [Option<bool>; SLOTS],
    /// The last short Echo value from the partner, or nothing.
    echo: Vec<u8>,
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
}

impl Oddities {
    /// Lets this many odd things happen to a node.
    pub fn new(seed: u64, steps: usize) -> Self {
        Self::with(Random::new(seed), steps)
    }

    /// The same with choices that somebody else may have made.
    pub fn with(mut random: Random, steps: usize) -> Self {
        let partner = Partner::new(&mut random);
        let mut oddities = Oddities {
            random,
            story: Story::default(),
            partner,
            start: 0,
            number: 0,
            asked: Default::default(),
            received: Default::default(),
            echo: Vec::new(),
            log: Vec::new(),
        };
        if oddities.start() {
            for _ in 0..steps {
                oddities.next();
            }
        }
        oddities
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    fn start(&mut self) -> bool {
        self.start = match self.random.below(12) {
            0 => self.random.number(),
            1 => (1 << 20) + self.random.below(3) as u64,
            2 => (1 << 20) - self.random.below(20) as u64,
            3..=6 => 1 << self.random.below(20),
            _ => 0,
        };
        let Partner {
            secret,
            salt,
            id_context,
            id,
            node,
            ..
        } = &self.partner;
        let line = format!(
            "context n {} {} {} {} {} {}",
            hex(secret),
            hex(salt),
            id_context
                .as_ref()
                .map_or("none".into(), |bytes| hex(bytes)),
            hex(node),
            hex(id),
            self.start
        );
        self.step(line) == "ok"
    }

    fn next(&mut self) {
        let slot = self.random.below(SLOTS);
        match self.random.below(20) {
            0 => {
                let count = *self.random.choose(&[0, 1, 2, 100, u32::MAX]);
                self.step(format!("reserve n {count}"));
            }
            1 | 2 => {
                let more = match self.random.below(10) {
                    0 => self.random.number(),
                    1..=3 => self.random.below(300) as u64,
                    _ => self.random.below(6) as u64,
                };
                let number = self.start.saturating_add(more);
                self.step(format!("stored n {number}"));
            }
            3..=5 => {
                let back = match self.echo.clone() {
                    echo if echo.is_empty() => self.random.bytes(8),
                    echo => echo,
                };
                let (content, outer) = (self.content(false, &back), self.outer());
                let result = self.step(format!(
                    "protect-request n {slot} {} {}",
                    hex(&content),
                    hex(&outer)
                ));
                if !result.contains(' ') {
                    self.asked[slot] = Some(number_of(&unhex(&result)));
                }
            }
            6 | 7 => match self.received[slot] {
                Some(true) => {
                    let long = self.random.bytes(8);
                    let content = self.content(true, &long);
                    self.step(format!("protect-response n {slot} {}", hex(&content)));
                }
                Some(false) => _ = self.step(format!("challenge n {slot}")),
                None => {}
            },
            8..=15 => {
                let message = self.request();
                let result = self.step(format!("verify-request n {slot} {}", hex(&message)));
                if !result.starts_with("refused") && !result.starts_with("unreadable") {
                    self.received[slot] = Some(result != "unproven");
                }
            }
            _ => {
                if let Some(asked) = self.asked[slot] {
                    let message = self.response(asked);
                    let line = format!("verify-response n {slot} {}", hex(&message));
                    if let Some(content) = self.step(line).strip_prefix("accepted ") {
                        let content = unhex(content);
                        let message = Message::read(&content).expect("a message");
                        let echo = message.option(option::ECHO).unwrap_or_default();
                        if (1..8).contains(&echo.len()) {
                            self.echo = echo.to_vec();
                        }
                    }
                }
            }
        }
    }

    /// A request from the partner.
    fn request(&mut self) -> Vec<u8> {
        self.number = match self.random.below(30) {
            0 => self.number.saturating_sub(self.random.below(4) as u64),
            1 => self.random.number() >> 24,
            _ => self.number + 1 + self.random.below(3) as u64,
        } % (1 << 40);
        let proof = integer(self.start);
        let content = self.content(false, &proof);
        let (id, number) = (self.partner.id.clone(), self.number);
        let sealed = self.partner.seal((&id, number), (&id, number), &content);
        let id_context = match self.random.below(8) {
            0 => Some(self.random.bytes(2)),
            1 => None,
            _ => self.partner.id_context.clone(),
        };
        let kid = match self.random.below(20) {
            0 => None,
            1 => Some(self.random.bytes(1)),
            _ => Some(id),
        };
        let header = self.header(Some(number), id_context, kid);
        self.message(Code::POST, &header, &sealed)
    }

    /// An answer to the request of the node with the number `asked`.
    fn response(&mut self, asked: u64) -> Vec<u8> {
        let number = match self.random.below(4) {
            0 => None,
            _ => Some(self.random.below(50) as u64),
        };
        let long = self.random.bytes(8);
        let content = self.content(true, &long);
        let (id, node) = (self.partner.id.clone(), self.partner.node.clone());
        let nonce = match number {
            Some(number) => (&id[..], number),
            None => (&node[..], asked),
        };
        let sealed = self.partner.seal(nonce, (&node, asked), &content);
        // Both may be left out. What is stated is usually right.
        let kid = match self.random.below(20) {
            0 => Some(self.random.bytes(1)),
            1..=4 => Some(id),
            _ => None,
        };
        let id_context = match self.random.below(20) {
            0 => Some(self.random.bytes(1)),
            1..=4 => self.partner.id_context.clone(),
            _ => None,
        };
        let header = self.header(number, id_context, kid);
        self.message(Code::CHANGED, &header, &sealed)
    }

    /// The value of the OSCORE option, sometimes not in its proper form.
    fn header(
        &mut self,
        number: Option<u64>,
        id_context: Option<Vec<u8>>,
        kid: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let mut digits = number.map_or(Vec::new(), |number| match integer(number) {
            digits if digits.is_empty() => vec![0],
            digits => digits,
        });
        if self.random.one_in(30) {
            digits.insert(0, 0);
        }
        let mut flags = digits.len() as u8;
        let mut rest = digits;
        if let Some(id_context) = id_context {
            flags |= 0x10;
            rest.push(id_context.len() as u8);
            rest.extend(id_context);
        }
        if let Some(kid) = kid {
            flags |= 0x08;
            rest.extend(kid);
        }
        if self.random.one_in(40) {
            flags ^= 1 << self.random.below(8);
        }
        if flags != 0 || self.random.one_in(4) {
            rest.insert(0, flags);
        }
        if self.random.one_in(40) {
            self.random.damage(&mut rest);
        }
        rest
    }

    /// The whole protected message, with some more options around it.
    fn message(&mut self, code: Code, header: &[u8], sealed: &[u8]) -> Vec<u8> {
        let mut options = self.options(&[3, 6, 7, 9, 39, 40], 40);
        if !self.random.one_in(40) {
            options.push((option::OSCORE, header.into()));
        }
        let code = match self.random.below(10) {
            0 => Code(self.random.number() as u8),
            _ => code,
        };
        let mut message = write(code, options, sealed);
        if self.random.one_in(20) {
            self.random.damage(&mut message);
        }
        message
    }

    /// Something to be protected: most of the time a message, and most of the
    /// time one that is permitted. If it has an Echo option, `echo` is the value
    /// that makes sense there.
    fn content(&mut self, is_response: bool, echo: &[u8]) -> Vec<u8> {
        let codes = match is_response {
            true => [Code::CONTENT, Code::CHANGED, Code::UNAUTHORIZED, Code(0xa3)],
            false => [Code::GET, Code::POST, Code::PUT, Code(0x1f)],
        };
        let code = match self.random.below(16) {
            0 => Code(self.random.number() as u8),
            _ => *self.random.choose(&codes),
        };
        let mut options = self.options(&[1, 3, 4, 7, 8, 9, 11, 12, 15, 35, 39, 258, 2053], 30);
        let odds = if is_response { 16 } else { 6 };
        for _ in 0..[1, 1, 2].get(self.random.below(odds)).copied().unwrap_or(0) {
            let values: [&[u8]; 6] = [&[], &[], &[1], &[0], &[0; 3], &[0; 4]];
            options.push((option::OBSERVE, (*self.random.choose(&values)).into()));
        }
        for _ in 0..[1, 1, 2].get(self.random.below(6)).copied().unwrap_or(0) {
            let value = match self.random.below(10) {
                0 => self.random.bytes(1),
                1 => self.random.bytes(7),
                2 => self.random.bytes(40),
                3 => self.random.bytes(41),
                4 => integer(self.start),
                _ => echo.into(),
            };
            options.push((option::ECHO, value));
        }
        let size = match self.random.below(100) {
            0..=2 => 4070 + self.random.below(30),
            3..=30 => 0,
            _ => self.random.below(30),
        };
        let payload = self.random.bytes(size);
        let mut content = write(code, options, &payload);
        if self.random.one_in(20) {
            self.random.damage(&mut content);
        }
        content
    }

    /// Options for outside the protection.
    fn outer(&mut self) -> Vec<u8> {
        let options = self.options(&[3, 3, 7, 39, 39, 40, 6], 20);
        let mut outer = write(Code(0), options, b"").split_off(1);
        if self.random.one_in(20) {
            self.random.damage(&mut outer);
        }
        outer
    }

    /// Each of these options once in `n` times.
    fn options(&mut self, numbers: &[u16], n: usize) -> Vec<(u16, Vec<u8>)> {
        let mut options = Vec::new();
        for &number in numbers {
            if self.random.one_in(n) {
                let size = self.random.below(16);
                options.push((number, self.random.bytes(size)));
            }
        }
        options
    }
}

/// The options in their order, whatever order they come in.
fn write(code: Code, mut options: Vec<(u16, Vec<u8>)>, payload: &[u8]) -> Vec<u8> {
    options.sort_by_key(|&(number, _)| number);
    let mut buffer = vec![0; 5000];
    let mut writer = Writer::new(&mut buffer, code);
    for (number, value) in options {
        writer.option(number, &value);
    }
    writer.payload(payload);
    writer.finish().expect("it fits").encoded().to_vec()
}

/// The other end, which holds the same secret as the node.
struct Partner {
    secret: Vec<u8>,
    salt: Vec<u8>,
    id_context: Option<Vec<u8>>,
    /// Its own ID.
    id: Vec<u8>,
    /// The ID of the node.
    node: Vec<u8>,
    key: nona_crypto::SealingKey,
    common_iv: [u8; 13],
}

impl Partner {
    fn new(random: &mut Random) -> Self {
        let mut some = |usual: usize, limit: usize| {
            let size = match random.below(30) {
                0 => limit + 1,
                1 => limit,
                2 => 0,
                3 => 1,
                _ => usual,
            };
            random.bytes(size)
        };
        let (secret, salt) = ([some(15, 40), vec![1]].concat(), some(8, 60));
        let (id, node) = (some(1, 7), some(2, 7));
        let id_context = some(3, 32);
        let id_context = random.one_in(3).then_some(id_context);
        let derivation = nona_crypto::Derivation::new(Hash::Sha256, &salt, &secret);
        let info = |id: &[u8], kind: &str, size: i64| {
            let mut buffer = [0; 100];
            let mut writer = CborWriter::new(&mut buffer);
            writer.array(5).bytes(id);
            match &id_context {
                Some(id_context) => writer.bytes(id_context),
                None => writer.null(),
            };
            writer.int(10).text(kind).int(size);
            writer.finish().expect("it fits").encoded().to_vec()
        };
        let key = derivation.sealing_key(AEAD, &info(&id, "Key", 16));
        let mut common_iv = [0; 13];
        derivation
            .bytes(&info(b"", "IV", 13), &mut common_iv)
            .expect("a possible size");
        Partner {
            key: key.expect("a possible size"),
            common_iv,
            secret,
            salt,
            id_context,
            id,
            node,
        }
    }

    /// `nonce` and `asked` are each an ID and a number.
    fn seal(&self, nonce: (&[u8], u64), asked: (&[u8], u64), content: &[u8]) -> Vec<u8> {
        let mut plain = [0; 13];
        // An ID that is too long is only there to be refused at the start.
        let id = &nonce.0[..nonce.0.len().min(7)];
        plain[0] = id.len() as u8;
        plain[8 - id.len()..8].copy_from_slice(id);
        plain[8..].copy_from_slice(&nonce.1.to_be_bytes()[3..]);
        let nonce: Vec<u8> = plain
            .iter()
            .zip(self.common_iv)
            .map(|(a, b)| a ^ b)
            .collect();

        let digits = match integer(asked.1) {
            digits if digits.is_empty() => vec![0],
            digits => digits,
        };
        let mut buffer = [0; 100];
        let mut writer = CborWriter::new(&mut buffer);
        writer.array(5).int(1).array(1).int(10);
        writer.bytes(asked.0).bytes(&digits).bytes(b"");
        let inner = writer.finish().expect("it fits").encoded().to_vec();
        let mut buffer = [0; 100];
        let mut writer = CborWriter::new(&mut buffer);
        writer.array(3).text("Encrypt0").bytes(b"").bytes(&inner);
        let associated = writer.finish().expect("it fits").encoded().to_vec();

        let mut sealed = vec![0; content.len() + 8];
        self.key
            .seal(&nonce, &associated, content, &mut sealed)
            .expect("the sizes fit");
        sealed
    }
}

/// The number that a protected message states.
fn number_of(protected: &[u8]) -> u64 {
    let message = Message::read(protected).expect("a message");
    let value = message.option(option::OSCORE).expect("it is protected");
    let size = usize::from(value[0] & 7);
    value[1..=size]
        .iter()
        .fold(0, |number, &byte| number << 8 | u64::from(byte))
}

/// A number without leading zeros.
fn integer(number: u64) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    bytes[zeros..].to_vec()
}
