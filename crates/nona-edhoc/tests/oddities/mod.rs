// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random handshakes in which something is wrong most of the time. Either somebody changes
//! the messages between two nodes, or one of the two is a partner that has the right keys and
//! sends what it should not. The library makes no such messages, so the partner makes them by
//! itself, in the plainest way.

use nona_cbor::Writer;
use nona_crypto::{Aead, Derivation, Hash, Kem, PrivateKey, PublicKey};
use nona_testkit::{Random, hex, unhex};

use crate::common::Story;

/// One random story.
pub struct Oddities {
    random: Random,
    story: Story,
    name: Vec<u8>,
    key: Vec<u8>,
    credentials: [Vec<u8>; 2],
    /// Every step so far, and its result.
    pub log: Vec<(String, String)>,
}

impl Oddities {
    pub fn new(seed: u64) -> Self {
        Self::with(Random::new(seed))
    }

    /// The same with choices that somebody else may have made.
    pub fn with(mut random: Random) -> Self {
        let name = some_id(&mut random);
        let key = 16 + random.below(33);
        let mut oddities = Oddities {
            story: Story::default(),
            name,
            key: random.bytes(key),
            credentials: [credential(&mut random, 1), credential(&mut random, 2)],
            random,
            log: Vec::new(),
        };
        match oddities.random.below(3) {
            0 => oddities.two_nodes(),
            1 => oddities.partner_begins(),
            _ => oddities.partner_answers(),
        };
        oddities
    }

    fn step(&mut self, line: String) -> String {
        let result = self.story.run(&line);
        self.log.push((line, result.clone()));
        result
    }

    /// The message that a step makes, or `None` if it is refused.
    fn message(&mut self, line: String) -> Option<Vec<u8>> {
        let result = self.step(line);
        (!result.starts_with("refused")).then(|| unhex(&result))
    }

    /// Hands over a message, after some that are not quite the same. Returns whether one was
    /// accepted.
    fn deliver(&mut self, command: &str, message: &[u8]) -> bool {
        while self.random.one_in(3) {
            let mut changed = message.to_vec();
            self.random.damage(&mut changed);
            if self.accepts(command, &changed) {
                return true;
            }
        }
        self.accepts(command, message)
    }

    fn accepts(&mut self, command: &str, message: &[u8]) -> bool {
        !self
            .step(format!("{command} {}", hex(message)))
            .starts_with("refused")
    }

    /// Bytes for a key pair. Some are none.
    fn key_bytes(&mut self) -> Vec<u8> {
        match self.random.below(30) {
            0 => vec![0xff; 32],
            1 => vec![0; 32],
            2 => self.random.bytes(31),
            _ => self.random.bytes(32),
        }
    }

    /// Bytes for a key pair of the partner. These always make one.
    fn good_key_bytes(&mut self) -> Vec<u8> {
        loop {
            let random = self.random.bytes(32);
            if PrivateKey::from_random(Kem::P256, &random, &mut [0; 32]).is_ok() {
                return random;
            }
        }
    }

    /// The end of a line about the shared key. Now and then something in it is wrong.
    fn shared(&mut self) -> String {
        let (mut name, mut key) = (self.name.clone(), self.key.clone());
        let [mut one, mut other] = self.credentials.clone();
        match self.random.below(24) {
            0 => name = some_id(&mut self.random),
            1 => self.random.damage(&mut key),
            2 => key.truncate(15),
            3 => self.random.damage(&mut one),
            4 => self.random.damage(&mut other),
            5 => std::mem::swap(&mut one, &mut other),
            6 => other = one.clone(),
            7 => name = self.random.bytes(116),
            _ => {}
        }
        format!("{} {} {} {}", hex(&name), hex(&key), hex(&one), hex(&other))
    }

    fn two_nodes(&mut self) -> Option<()> {
        let (one, random) = (some_id(&mut self.random), self.key_bytes());
        let message = self.message(format!("begin n {} {}", hex(&one), hex(&random)))?;
        self.deliver("message-1 h", &message).then_some(())?;
        let (other, random) = (some_id(&mut self.random), self.key_bytes());
        let message = self.message(format!("answer-1 h {} {}", hex(&other), hex(&random)))?;
        self.deliver("message-2 n", &message).then_some(())?;
        let shared = self.shared();
        let message = self.message(format!("answer-2 n {shared}"))?;
        self.deliver("message-3 h", &message).then_some(())?;
        self.accept_3()?;
        let message = self.message("answer-3 h".into())?;
        self.export("h");
        self.deliver("message-4 n", &message).then_some(())?;
        self.export("n");
        Some(())
    }

    /// Tries keys until one is accepted or three were not.
    fn accept_3(&mut self) -> Option<()> {
        (0..3).find_map(|_| {
            let shared = self.shared();
            (self.step(format!("accept-3 h {shared}")) == "ok").then_some(())
        })
    }

    fn export(&mut self, node: &str) {
        for (label, size) in [(0, 16), (1, 8), (2, 32), (3, 2)] {
            self.step(format!("export {node} {label} - {size}"));
        }
        let size = 1 + self.random.below(200);
        let context = self.random.below(34);
        let context = hex(&self.random.bytes(context));
        let label = self.random.number() as u16;
        self.step(format!("export {node} {label} {context} {size}"));
    }

    /// External authorization data, or something like it. It is good half of the time.
    fn data(&mut self) -> Vec<u8> {
        if self.random.one_in(3) {
            return Vec::new();
        }
        let is_good = self.random.one_in(2);
        let mut data = Vec::new();
        for _ in 0..self.random.below(4) {
            let mut buffer = [0; 200];
            let mut writer = Writer::new(&mut buffer);
            let size = [0, 1, 5, 60, 122][self.random.below(5)];
            match self.random.below(if is_good { 3 } else { 9 }) {
                0 => writer.int(self.random.below(40) as i64),
                1 | 2 => writer
                    .int(self.random.below(70_000) as i64)
                    .bytes(&self.random.bytes(size)),
                3 => writer.int(-1 - self.random.below(30) as i64),
                4 => writer.bytes(&self.random.bytes(size)),
                5 => writer.text("text"),
                6 => writer.bool(true),
                7 => writer.array(1).int(1),
                _ => writer.null(),
            };
            data.extend(writer.finish_sequence().expect("there is room").encoded());
        }
        if !is_good && self.random.one_in(4) {
            self.random.damage(&mut data);
        }
        data
    }

    /// An ID or a name in its short form. One time in ten it is in another one.
    fn short(&mut self, bytes: &[u8]) -> Vec<u8> {
        match self.random.below(20) {
            0 => string(bytes),
            1 => [&[0xa1, 0x04][..], &string(bytes)].concat(),
            _ => short(bytes),
        }
    }

    /// The partner sends message 1 and message 3 to the node.
    fn partner_begins(&mut self) -> Option<()> {
        let mut public = [0; 32];
        let private = PrivateKey::from_random(Kem::P256, &self.good_key_bytes(), &mut public);
        let private = private.expect("a good key");
        let own_id = some_id(&mut self.random);
        let method = match self.random.below(10) {
            0 => vec![self.random.below(24) as u8],
            1 => vec![0x18, 0x18],
            _ => vec![4],
        };
        let suites: &[u8] = match self.random.below(14) {
            0 => &[0x82, 0x02, 0x02],
            1 => &[0x82, 0x03, 0x02],
            2 => &[0x83, 0x06, 0x20, 0x02],
            3 => &[0x81, 0x02],
            4 => &[0x82, 0x02, 0x03],
            5 => &[0x03],
            6 => &[0x82, 0x40, 0x02],
            _ => &[0x02],
        };
        let mut key = public.to_vec();
        if self.random.one_in(8) {
            self.random.damage(&mut key);
        }
        let (id, data) = (self.short(&own_id), self.data());
        let message = [&method[..], suites, &string(&key), &id, &data].concat();
        self.deliver("message-1 h", &message).then_some(())?;

        // Something may have changed on the way, and then nothing fits any more.
        let (last, _) = self.log.last().expect("a message was accepted");
        let message = unhex(last.split(' ').next_back().expect("a message"));
        let (other_id, random) = (some_id(&mut self.random), self.key_bytes());
        let answer = self.message(format!("answer-1 h {} {}", hex(&other_id), hex(&random)))?;
        let content = &answer[2..];
        let th_2 = digest(&[&string(&content[..32]), &string(&digest(&[&message]))]);
        let secret = private.decapsulate(&content[..32]).expect("a good key");
        let first = secret.derivation(Hash::Sha256, &th_2);
        let plaintext = combine(
            &content[32..],
            &expand(&first, 0, &th_2, content.len() - 32),
        );
        let th_3 = digest(&[&string(&th_2), &plaintext]);

        for _ in 0..1 + self.random.below(3) {
            let data = self.data();
            let second = with_shared_key(&first, &th_3, &self.key);
            let [one, other] = &self.credentials;
            let external = [&short(&self.name)[..], &string(&th_3), one, other].concat();
            let sealed = seal(&second, (3, 4), &th_3, &external, &data);
            let (name, more) = (self.name.clone(), self.random.one_in(20));
            let mut text = [self.short(&name), string(&sealed)].concat();
            if more {
                text.push(0);
            }
            let encrypted = combine(&text, &expand(&first, 12, &th_3, text.len()));
            if self.deliver("message-3 h", &string(&encrypted)) && self.accept_3().is_some() {
                self.step("answer-3 h".into());
                self.export("h");
                return Some(());
            }
        }
        None
    }

    /// The partner sends message 2 and message 4 to the node.
    fn partner_answers(&mut self) -> Option<()> {
        let (own_id, random) = (some_id(&mut self.random), self.key_bytes());
        let begin = format!("begin n {} {}", hex(&own_id), hex(&random));
        let message = self.message(begin)?;
        let (th_2, first, plaintext) = loop {
            let mut ciphertext = [0; 32];
            let secret = PublicKey::check(Kem::P256, &message[4..36])
                .and_then(|key| key.encapsulate(&self.good_key_bytes(), &mut ciphertext))
                .expect("two good keys");
            let th_2 = digest(&[&string(&ciphertext), &string(&digest(&[&message]))]);
            let first = secret.derivation(Hash::Sha256, &th_2);
            let id = match self.random.one_in(10) {
                true => own_id.clone(),
                false => some_id(&mut self.random),
            };
            let plaintext = [self.short(&id), self.data()].concat();
            let encrypted = combine(&plaintext, &expand(&first, 0, &th_2, plaintext.len()));
            let message = string(&[&ciphertext[..], &encrypted].concat());
            if self.deliver("message-2 n", &message) {
                break (th_2, first, plaintext);
            }
            if self.random.one_in(4) {
                return None;
            }
        };
        let shared = self.shared();
        self.message(format!("answer-2 n {shared}"))?;
        let th_3 = digest(&[&string(&th_2), &plaintext]);
        let second = with_shared_key(&first, &th_3, &self.key);
        let [one, other] = &self.credentials;
        let th_4 = digest(&[&string(&th_3), &short(&self.name), one, other]);
        for _ in 0..1 + self.random.below(3) {
            let data = self.data();
            let sealed = seal(&second, (8, 9), &th_4, &th_4, &data);
            if self.deliver("message-4 n", &string(&sealed)) {
                self.export("n");
                return Some(());
            }
        }
        None
    }
}

/// Mostly one or two bytes, and sometimes too long.
fn some_id(random: &mut Random) -> Vec<u8> {
    let size = match random.below(16) {
        0 => 0,
        1..=3 => 1 + random.below(8),
        4..=8 => 2,
        _ => 1,
    };
    let mut id = random.bytes(size);
    if size == 1 && random.one_in(2) {
        id[0] &= 0x3f; // more of them are small integers then
    }
    id
}

/// An item in the strict form, and never the same for both nodes.
fn credential(random: &mut Random, which: i64) -> Vec<u8> {
    let mut buffer = [0; 128];
    let mut writer = Writer::new(&mut buffer);
    let size = [0, 10, 40, 122][random.below(4)];
    writer.array(2).int(which).bytes(&random.bytes(size));
    writer.finish().expect("there is room").encoded().to_vec()
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let size = bytes.len();
    match size {
        0..24 => [&[0x40 | size as u8][..], bytes].concat(),
        24..256 => [&[0x58, size as u8][..], bytes].concat(),
        _ => [&[0x59, (size >> 8) as u8, size as u8][..], bytes].concat(),
    }
}

fn short(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [0..0x18 | 0x20..0x38] => bytes.to_vec(),
        _ => string(bytes),
    }
}

fn digest(parts: &[&[u8]]) -> Vec<u8> {
    Hash::Sha256.of(parts).as_slice().to_vec()
}

fn combine(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

fn info(label: u8, context: &[u8], size: usize) -> Vec<u8> {
    let mut buffer = [0; 64];
    let mut writer = Writer::new(&mut buffer);
    writer.int(label.into()).bytes(context).int(size as i64);
    writer
        .finish_sequence()
        .expect("there is room")
        .encoded()
        .to_vec()
}

fn expand(secret: &Derivation, label: u8, context: &[u8], size: usize) -> Vec<u8> {
    let mut output = vec![0; size];
    let info = info(label, context, size);
    secret.bytes(&info, &mut output).expect("not too much");
    output
}

fn with_shared_key(first: &Derivation, th_3: &[u8], key: &[u8]) -> Derivation {
    Derivation::new(Hash::Sha256, &expand(first, 5, th_3, 32), key)
}

fn seal(
    secret: &Derivation,
    (key, nonce): (u8, u8),
    transcript: &[u8],
    external: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let associated = [&[0x83, 0x68][..], b"Encrypt0", &[0x40], &string(external)].concat();
    let mut sealed = vec![0; plaintext.len() + 8];
    let key = secret.sealing_key(Aead::AesCcm16_64_128, &info(key, transcript, 16));
    let nonce = expand(secret, nonce, transcript, 13);
    key.and_then(|key| key.seal(&nonce, &associated, plaintext, &mut sealed))
        .expect("the sizes are right");
    sealed
}
