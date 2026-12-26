// SPDX-License-Identifier: MIT OR Apache-2.0

//! The notation of `spec/vectors/README.md` for the files that begin with 01.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use nona_credential::{Credential, Draft, DraftHolder, Holder, Id, Key, Refusal, Root};
use nona_credential::{MAX_SIZE, Signer, Trust, session_credential};
use nona_crypto::{Signature, SigningKey};
use nona_testkit::{hex, unhex};

pub const ALGORITHM: Signature = Signature::Esp256;

/// What a line about reading gives. It does not change anything, so no line depends on another.
pub fn answer(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    let result = match words[..] {
        ["key", public] => key(public),
        ["id", key] => Key::read(&unhex(key)).map(|key| key.id().to_string()),
        ["root", root] => Root::read(&unhex(root)).map(|root| format!("is {}", root.realm())),
        ["check-head", root, epoch, withdrawn, credential] => {
            let credential = unhex(credential);
            with_trust(root, epoch, withdrawn, "none", |trust| {
                trust.check_head(&credential).map(|found| show(&found))
            })
        }
        [
            "check-admitted",
            root,
            epoch,
            withdrawn,
            time,
            head,
            credential,
        ] => {
            let (head, credential) = (unhex(head), unhex(credential));
            with_trust(root, epoch, withdrawn, time, |trust| {
                let found = trust.check_admitted(&head, &credential);
                found.map(|found| show(&found))
            })
        }
        ["session-credential", id, name] => {
            let id = Id::from_bytes(unhex(id).try_into().expect("an ID has 32 bytes"));
            session_credential(&id, &unhex(name), &mut [0; 84]).map(hex)
        }
        _ => panic!("not a case: {line}"),
    };
    result.unwrap_or_else(refused)
}

pub fn refused(refusal: Refusal) -> String {
    format!("refused {}", refusal.name())
}

fn key(public: &str) -> Result<String, Refusal> {
    let mut buffer = [0; Key::MAX_SIZE];
    let key = Key::write(ALGORITHM, &unhex(public), &mut buffer)?;
    Ok(hex(key.encoded()))
}

/// Does something with a reader that knows this.
fn with_trust<T>(
    root: &str,
    epoch: &str,
    withdrawn: &str,
    time: &str,
    work: impl FnOnce(&Trust<'_>) -> T,
) -> T {
    let root = unhex(root);
    let withdrawn: Vec<Id> = unhex(withdrawn)
        .chunks(Id::SIZE)
        .map(|id| Id::from_bytes(id.try_into().expect("an ID has 32 bytes")))
        .collect();
    work(&Trust {
        root: Root::read(&root).expect("the root is good"),
        epoch: epoch.parse().expect("an epoch is a number"),
        withdrawn: &withdrawn,
        time: (time != "none").then(|| time.parse().expect("the time is a number")),
    })
}

/// Everything that a credential says.
pub fn show(found: &Credential<'_>) -> String {
    let tags: Vec<&str> = found.tags().collect();
    assert!(tags.iter().all(|tag| found.has_tag(tag)) && !found.has_tag("nobody"));
    let tags = if tags.is_empty() {
        "-".into()
    } else {
        tags.join(",")
    };
    let role = found.role().name();
    let start = format!(
        "is {role} {} {tags} {} {}",
        found.id(),
        hex(found.key().encoded()),
        found.epoch()
    );
    match found.holder() {
        Holder::Head { epoch, keys } => {
            assert_eq!(*epoch, found.epoch());
            let keys: Vec<u8> = keys
                .clone()
                .flat_map(|key| key.encoded().to_vec())
                .collect();
            format!("{start} {}", hex(&keys))
        }
        Holder::Extension { .. } => start,
        Holder::Client { until, .. } => format!("{start} {until}"),
    }
}

/// What a line about making gives. The lines that begin with "sign" belong to nona-crypto.
pub fn make(line: &str) -> String {
    let words: Vec<&str> = line.split(' ').collect();
    made(&words)
        .map(|bytes| hex(&bytes))
        .unwrap_or_else(refused)
}

fn made(words: &[&str]) -> Result<Vec<u8>, Refusal> {
    let publics = |words: &[&str]| -> Vec<Vec<u8>> {
        let bytes: Vec<u8> = words.iter().flat_map(|word| unhex(word)).collect();
        bytes.chunks(65).map(<[u8]>::to_vec).collect()
    };
    if let ["make-root", keys @ ..] = words {
        return with_keys(&publics(keys), |keys| {
            let mut buffer = [0; Root::MAX_SIZE];
            Root::write(keys, &mut buffer)?;
            let size = 1 + 77 * keys.len();
            Ok(buffer[..size].to_vec())
        });
    }
    let [command, keys, random, realm, public, tags, rest @ ..] = words else {
        panic!("not a case: {words:?}");
    };
    let id = |word: &str| Id::from_bytes(unhex(word).try_into().expect("an ID has 32 bytes"));
    let signing: Vec<SigningKey> = unhex(keys)
        .chunks(32)
        .map(|key| SigningKey::from_random(ALGORITHM, key, &mut [0; 65]).expect("a key"))
        .collect();
    let random = unhex(random);
    let signers: Vec<Signer<'_>> = signing
        .iter()
        .zip(random.chunks(32))
        .map(|(key, random)| Signer { key, random })
        .collect();
    let tags: Vec<&str> = match *tags {
        "-" => Vec::new(),
        tags => tags.split(',').collect(),
    };
    let sign = |key: &Key<'_>, holder: DraftHolder<'_>| {
        let draft = Draft {
            realm: id(realm),
            key,
            tags: &tags,
            holder,
        };
        // Whatever fits is written, and the buffer may be as small as that.
        let mut buffer = [0; MAX_SIZE];
        let made = draft.sign(&signers, &mut buffer)?.to_vec();
        for size in [0, 1, made.len() / 2, made.len() - 1] {
            let refusal = draft.sign(&signers, &mut buffer[..size]).unwrap_err();
            assert!(matches!(refusal, Refusal::NoSpace { needed } if needed == made.len()));
        }
        assert_eq!(draft.sign(&signers, &mut buffer[..made.len()])?, made);
        Ok(made)
    };
    with_keys(&publics(&[public]), |key| match (*command, rest) {
        ("make-head", [epoch, records]) => with_keys(&publics(&[records]), |keys| {
            let epoch = epoch.parse().expect("an epoch is a number");
            sign(&key[0], DraftHolder::Head { epoch, keys })
        }),
        ("make-extension", [signer]) => {
            sign(&key[0], DraftHolder::Extension { signer: id(signer) })
        }
        ("make-client", [signer, until]) => sign(
            &key[0],
            DraftHolder::Client {
                signer: id(signer),
                until: until.parse().expect("the time is a number"),
            },
        ),
        _ => panic!("not a case: {words:?}"),
    })
}

/// Writes these public keys as they stand in records, and does something with them.
fn with_keys<T>(
    publics: &[Vec<u8>],
    work: impl FnOnce(&[Key<'_>]) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    let mut buffers = vec![[0; Key::MAX_SIZE]; publics.len()];
    let keys: Result<Vec<Key<'_>>, Refusal> = publics
        .iter()
        .zip(&mut buffers)
        .map(|(public, buffer)| Key::write(ALGORITHM, public, buffer))
        .collect();
    work(&keys?)
}
