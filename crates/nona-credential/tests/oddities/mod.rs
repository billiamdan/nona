// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random questions about credentials, honest and hostile ones.
//!
//! Bytes that are changed at random are nearly always refused by the reader of CBOR or because a
//! signature does not fit any more, and say little about the rest. So most of these credentials are
//! changed first and signed after that, by somebody who has all the keys. This does not use the
//! library's writer, which is under test, too.

use std::sync::OnceLock;

use nona_credential::{Id, Key, MAX_SIZE};
use nona_crypto::{Signature, SigningKey};
use nona_testkit::{Random, hex};

const KIND: &str = "application/x.nona.credential";
const ESP256: i64 = -9;

/// An item of CBOR, right or wrong: the entries of a map can stand in any order.
#[derive(Clone, Debug, PartialEq)]
enum Tree {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Tree>),
    Map(Vec<(Tree, Tree)>),
    Bool(bool),
    Null,
}

use Tree::{Array, Bool, Bytes, Int, Map, Null, Text};

fn head(first: u8, number: u64, out: &mut Vec<u8>) {
    let size = match number {
        0..=23 => {
            out.push(first | number as u8);
            return;
        }
        24..=0xff => 0,
        0x100..=0xffff => 1,
        0x1_0000..=0xffff_ffff => 2,
        _ => 3,
    };
    out.push(first | (24 + size));
    out.extend_from_slice(&number.to_be_bytes()[8 - (1 << size)..]);
}

impl Tree {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Int(value) if *value < 0 => head(0x20, !*value as u64, out),
            Int(value) => head(0x00, *value as u64, out),
            Bytes(content) => {
                head(0x40, content.len() as u64, out);
                out.extend_from_slice(content);
            }
            Text(content) => {
                head(0x60, content.len() as u64, out);
                out.extend_from_slice(content.as_bytes());
            }
            Array(items) => {
                head(0x80, items.len() as u64, out);
                items.iter().for_each(|item| item.write(out));
            }
            Map(entries) => {
                head(0xa0, entries.len() as u64, out);
                for (key, value) in entries {
                    key.write(out);
                    value.write(out);
                }
            }
            Bool(value) => out.push(if *value { 0xf5 } else { 0xf4 }),
            Null => out.push(0xf6),
        }
    }

    fn encoded(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// How many items there are in it, itself included.
    fn count(&self) -> usize {
        1 + match self {
            Array(items) => items.iter().map(Tree::count).sum(),
            Map(entries) => entries.iter().map(|(k, v)| k.count() + v.count()).sum(),
            _ => 0,
        }
    }

    /// The item with this number.
    fn at(&mut self, number: usize) -> &mut Tree {
        if number == 0 {
            return self;
        }
        let mut left = number - 1;
        let inside: Vec<&mut Tree> = match self {
            Array(items) => items.iter_mut().collect(),
            Map(entries) => entries.iter_mut().flat_map(|(k, v)| [k, v]).collect(),
            _ => panic!("there are not so many items"),
        };
        for item in inside {
            let count = item.count();
            if left < count {
                return item.at(left);
            }
            left -= count;
        }
        panic!("there are not so many items");
    }

    /// Changes one item somewhere in it.
    fn change(&mut self, random: &mut Random) {
        let number = random.below(self.count());
        let item = self.at(number);
        if random.one_in(6) {
            *item = any(random);
            return;
        }
        match item {
            Int(value) => {
                *value = match random.below(7) {
                    0 => -*value,
                    1 => value.saturating_add(1),
                    2 => value.saturating_sub(1),
                    3 => {
                        *random.choose(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, -1, -7, -9, -49, -65537])
                    }
                    4 => i64::from(u32::MAX) + random.below(2) as i64,
                    // The same in its last 32 bits.
                    5 => value.wrapping_add(*random.choose(&[1 << 32, -1 << 32])),
                    _ => *random.choose(&[i64::MIN, i64::MAX]),
                }
            }
            Bytes(content) => random.damage(content),
            Text(content) => match random.below(6) {
                0 => content.clear(),
                1 => _ = content.pop(),
                2 => content
                    .push(*random.choose(&['a', 'z', '0', '9', '-', 'A', '_', '/', '`', '{', 'ß'])),
                3 => *content = content.to_uppercase(),
                4 => content.insert(0, '-'),
                _ => *content = "t".repeat(31 + random.below(3)),
            },
            Array(items) => {
                let at = random.below(items.len() + 1);
                match random.below(4) {
                    0 if at < items.len() => _ = items.remove(at),
                    1 if at < items.len() => items.insert(at, items[at].clone()),
                    2 if at < items.len() => items.swap(0, at),
                    _ => items.insert(at, any(random)),
                }
            }
            Map(entries) => {
                let at = random.below(entries.len() + 1);
                match random.below(6) {
                    0 | 1 if at < entries.len() => _ = entries.remove(at),
                    2 if at < entries.len() => entries.insert(at, entries[at].clone()),
                    3 if at < entries.len() => entries.swap(0, at),
                    _ => {
                        let key = any(random);
                        entries.insert(at, (key, any(random)));
                        // Otherwise the reader of CBOR refuses nearly all of these.
                        if !random.one_in(8) {
                            entries.sort_by_key(|(key, _)| key.encoded());
                        }
                    }
                }
            }
            Bool(value) => *value = !*value,
            Null => *item = any(random),
        }
    }
}

/// Something small.
fn any(random: &mut Random) -> Tree {
    match random.below(8) {
        0 => Null,
        1 => Bool(random.one_in(2)),
        2 => {
            let size = *random.choose(&[0, 1, 31, 32, 33]);
            Bytes(random.bytes(size))
        }
        3 => Text((*random.choose(&["", "a", "kitchen", "Kitchen", KIND])).into()),
        4 => Array(Vec::new()),
        5 => Map(Vec::new()),
        _ => Int(random.below(12) as i64 - 4),
    }
}

/// A key pair that everybody can know.
struct Pair {
    private: SigningKey,
    x: Vec<u8>,
    y: Vec<u8>,
    id: Id,
}

impl Pair {
    fn new(number: u8) -> Self {
        let mut public = [0; 65];
        let private = SigningKey::from_random(Signature::Esp256, &[number; 32], &mut public);
        let mut buffer = [0; Key::MAX_SIZE];
        let key = Key::write(Signature::Esp256, &public, &mut buffer).expect("a key");
        Pair {
            private: private.expect("a key"),
            x: public[1..33].to_vec(),
            y: public[33..].to_vec(),
            id: key.id(),
        }
    }

    fn key(&self) -> Tree {
        Map(vec![
            (Int(1), Int(2)),
            (Int(3), Int(ESP256)),
            (Int(-1), Int(1)),
            (Int(-2), Bytes(self.x.clone())),
            (Int(-3), Bytes(self.y.clone())),
        ])
    }
}

/// The key pairs by number. 0 and 1 are the root keys, 2 is a Head, 3 and 4 are its keys for
/// records, and the others are nodes.
fn pairs() -> &'static [Pair] {
    static PAIRS: OnceLock<Vec<Pair>> = OnceLock::new();
    PAIRS.get_or_init(|| (1..=8).map(Pair::new).collect())
}

fn key_of(number: usize) -> Tree {
    pairs()[number].key()
}

/// Two realms: one with a single root key, and one with both.
fn root(size: usize) -> Vec<u8> {
    Array((0..size).map(key_of).collect()).encoded()
}

/// A digest is a byte string of 32 bytes.
fn realm(size: usize) -> Tree {
    let id = nona_crypto::Hash::Sha256.of(&[&root(size)]);
    Bytes(id.as_slice().to_vec())
}

fn tags(random: &mut Random) -> Tree {
    let count = random.below(3);
    let mut tags: Vec<&str> = (0..count)
        .map(|_| *random.choose(&["a", "b", "kitchen", "light", "z-9"]))
        .collect();
    tags.sort_by_key(|tag| (tag.len(), *tag));
    tags.dedup();
    Map(tags
        .iter()
        .map(|tag| (Text((*tag).into()), Bool(true)))
        .collect())
}

fn claims(key: Tree, about: Vec<(Tree, Tree)>, end: Option<i64>) -> Tree {
    let mut claims: Vec<(Tree, Tree)> = end.map(|end| (Int(4), Int(end))).into_iter().collect();
    claims.push((Int(8), Map(vec![(Int(1), key)])));
    claims.push((Int(-65537), Map(about)));
    Map(claims)
}

/// Signs this with these keys. Now and then something is wrong with a header or a signature.
fn sign(random: &mut Random, claims: &Tree, signers: &[usize], oddly: bool) -> Vec<u8> {
    let payload = claims.encoded();
    let mut header = Map(vec![(Int(16), Text(KIND.into()))]);
    if oddly && random.one_in(12) {
        header.change(random);
    }
    let header = header.encoded();
    let mut signers = signers.to_vec();
    if oddly && random.one_in(8) {
        let at = random.below(signers.len() + 1);
        match random.below(3) {
            0 if at < signers.len() => _ = signers.remove(at),
            1 if at < signers.len() => signers.swap(0, at),
            _ => signers.insert(at, random.below(8)),
        }
    }
    let signatures = signers
        .iter()
        .map(|&signer| {
            let mut own = Map(vec![(Int(1), Int(ESP256))]);
            if oddly && random.one_in(25) {
                own.change(random);
            }
            let own = own.encoded();
            let signed = Array(vec![
                Text("Signature".into()),
                Bytes(header.clone()),
                Bytes(own.clone()),
                Bytes(Vec::new()),
                Bytes(payload.clone()),
            ]);
            let mut signature = [0; 64];
            let extra = random.bytes(32);
            let key = &pairs()[signer].private;
            key.sign(&[&signed.encoded()], &extra, &mut signature)
                .expect("the sizes are right");
            Array(vec![Bytes(own), Map(Vec::new()), Bytes(signature.to_vec())])
        })
        .collect();
    let mut record = Array(vec![
        Bytes(header),
        Map(Vec::new()),
        Bytes(payload),
        Array(signatures),
    ]);
    if oddly && random.one_in(8) {
        record.change(random);
    }
    let mut record = record.encoded();
    if oddly && random.one_in(16) {
        random.damage(&mut record);
    }
    if oddly && random.one_in(40) {
        fill_up(random, &mut record);
    }
    record
}

/// Makes this almost as long as a credential or a root may be, or a little longer.
fn fill_up(random: &mut Random, encoded: &mut Vec<u8>) {
    encoded.resize(MAX_SIZE - 4 + random.below(10), 0);
}

/// One question, in the notation of `spec/vectors/README.md`.
pub fn random_question(random: &mut Random) -> String {
    let roots = 1 + usize::from(random.one_in(4));
    match random.below(20) {
        0 => {
            let mut root = Array((0..roots).map(key_of).collect());
            root.change(random);
            let mut root = root.encoded();
            if random.one_in(10) {
                fill_up(random, &mut root);
            }
            return format!("root {}", hex(&root));
        }
        1 => {
            let mut key = key_of(random.below(8));
            if !random.one_in(4) {
                key.change(random);
            }
            return format!("id {}", hex(&key.encoded()));
        }
        2 => {
            let pair = &pairs()[random.below(8)];
            let mut public = [&[4], &pair.x[..], &pair.y].concat();
            if !random.one_in(4) {
                random.damage(&mut public);
            }
            return format!("key {}", hex(&public));
        }
        3 => {
            let size = random.below(10);
            let (id, name) = (random.bytes(32), random.bytes(size));
            return format!("session-credential {} {}", hex(&id), hex(&name));
        }
        _ => {}
    }
    // Usually only one thing is wrong, and in the credential about which this is.
    let is_head = random.one_in(3);
    let odd = [is_head || random.one_in(10), !is_head];

    let two_keys = random.one_in(3);
    let records: &[usize] = if two_keys { &[3, 4] } else { &[3] };
    let epoch = *random.choose(&[0, 1, 7, 8, 0x100, 0x1_0007, 1 << 31, u32::MAX]);
    let mut head = claims(
        key_of(2),
        vec![
            (Int(1), realm(roots)),
            (Int(2), Int(1)),
            (Int(3), tags(random)),
            (Int(4), Int(epoch.into())),
            (
                Int(5),
                Array(records.iter().map(|&number| key_of(number)).collect()),
            ),
        ],
        None,
    );
    if odd[0] && random.one_in(2) {
        head.change(random);
    }
    let signers: Vec<usize> = (0..roots).collect();
    let head = sign(random, &head, &signers, odd[0]);

    let seen = *random.choose(&[
        0,
        0,
        epoch,
        epoch.saturating_sub(1),
        epoch.saturating_add(1),
        // The same in its last 16 bits, or in all but the first.
        epoch ^ 0x1_0000,
        epoch ^ (1 << 31),
    ]);
    let count = random.below(4);
    let withdrawn: Vec<u8> = (0..count)
        .flat_map(|_| {
            let number = if random.one_in(4) { random.below(8) } else { 7 };
            let mut id = *pairs()[number].id.as_bytes();
            // One that is almost the same.
            if random.one_in(4) {
                id[*random.choose(&[0, 4, 31])] ^= 1;
            }
            id
        })
        .collect();
    let start = format!("{} {seen} {}", hex(&root(roots)), hex(&withdrawn));
    // Everything is right in itself, but it is about something else.
    let aim = if random.one_in(5) {
        random.below(6)
    } else {
        usize::MAX
    };
    if is_head {
        return format!("check-head {start} {}", hex(&head));
    }

    let node = 5 + random.below(2);
    let is_client = random.one_in(2);
    let end = *random.choose(&[0, 1, 1_800_000_000, (1 << 32) + 1, i64::MAX]);
    let mut key = key_of(node);
    if let (4, Map(entries)) = (aim, &mut key) {
        entries[4].1 = Bytes(pairs()[6].x.clone());
    }
    let signer = if aim == 1 { 3 } else { 2 };
    let mut admitted = claims(
        key,
        vec![
            (Int(1), realm(if aim == 0 { 3 - roots } else { roots })),
            (Int(2), Int(2 + i64::from(is_client))),
            (Int(3), tags(random)),
            (Int(6), Bytes(pairs()[signer].id.as_bytes().to_vec())),
        ],
        is_client.then_some(end),
    );
    if aim > 5 && random.one_in(2) {
        admitted.change(random);
    }
    let by = match aim {
        2 => &[2, 3][..records.len()],
        5 => &[3, 4, 0][..records.len() + 1],
        _ => records,
    };
    let is_odd = aim > 5 && random.one_in(2);
    let mut admitted = sign(random, &admitted, by, is_odd);
    if aim == 3 {
        admitted.clone_from(&head);
    }
    let end = end as u64;
    let time = match random.below(6) {
        0 => "none".into(),
        1 => end.to_string(),
        2 => (end + 1).to_string(),
        3 => (end ^ (1 << 32)).to_string(),
        _ => end.saturating_sub(1).to_string(),
    };
    format!(
        "check-admitted {start} {time} {} {}",
        hex(&head),
        hex(&admitted)
    )
}
