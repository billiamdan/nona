// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a program sees of the crate beyond the test vectors.

mod common;
mod oddities;

use std::collections::HashMap;

use nona_credential::{Draft, DraftHolder, Holder, Id, Key, MAX_SIZE, Record, Refusal, Root};
use nona_credential::{SESSION_CREDENTIAL_SIZE, Signer, Trust, session_credential};
use nona_crypto::{Signature, SigningKey};
use nona_edhoc::{Credentials, Got1, Refusal as EdhocRefusal, Sent1, SharedKey, Suite};
use nona_testkit::{Random, setting};

const ALGORITHM: Signature = Signature::Esp256;

fn pair(number: u8) -> (SigningKey, [u8; 65]) {
    let mut public = [0; 65];
    let key = SigningKey::from_random(ALGORITHM, &[number; 32], &mut public).unwrap();
    (key, public)
}

fn key(public: &[u8; 65]) -> Key<'static> {
    Key::write(ALGORITHM, public, Box::leak(Box::new([0; Key::MAX_SIZE]))).unwrap()
}

/// A realm with one Head and a node, and all that is needed to make them once more.
struct Realm {
    root_key: SigningKey,
    records_key: SigningKey,
    root: Root<'static>,
    head: Key<'static>,
    records: [Key<'static>; 1],
    node: Key<'static>,
}

impl Realm {
    fn new() -> Self {
        let ((root_key, root), (records_key, records)) = (pair(1), pair(2));
        let root = Root::write(&[key(&root)], Box::leak(Box::new([0; 1024]))).unwrap();
        Realm {
            root_key,
            records_key,
            root,
            head: key(&pair(3).1),
            records: [key(&records)],
            node: key(&pair(4).1),
        }
    }

    fn draft_of_head(&self, epoch: u32) -> Draft<'_> {
        Draft {
            realm: self.root.realm(),
            key: &self.head,
            tags: &[],
            holder: DraftHolder::Head {
                epoch,
                keys: &self.records,
            },
        }
    }

    fn draft_of_node(&self) -> Draft<'_> {
        Draft {
            realm: self.root.realm(),
            key: &self.node,
            tags: &["kitchen"],
            holder: DraftHolder::Extension {
                signer: self.head.id(),
            },
        }
    }

    fn trust(&self, epoch: u32) -> Trust<'static> {
        Trust {
            root: self.root.clone(),
            epoch,
            withdrawn: &[],
            time: None,
        }
    }
}

fn sign(draft: Draft<'_>, by: &SigningKey) -> Vec<u8> {
    let signer = Signer {
        key: by,
        random: &[9; 32],
    };
    draft.sign(&[signer], &mut [0; MAX_SIZE]).unwrap().to_vec()
}

#[test]
fn an_id_is_shown_as_its_digits() {
    let id = Id::from_bytes(std::array::from_fn(|i| (i * 9) as u8));
    let digits = "0009121b242d363f48515a636c757e879099a2abb4bdc6cfd8e1eaf3fc050e17";
    assert_eq!(id.to_string(), digits);
    assert_eq!(format!("{id:?}"), format!("Id({digits})"));
    assert_eq!(id.as_bytes()[1], 9);
}

#[test]
fn the_sizes_that_are_promised_are_enough_and_no_larger() {
    let realm = Realm::new();
    assert_eq!(realm.head.encoded().len(), Key::MAX_SIZE);
    let mut small = [0; SESSION_CREDENTIAL_SIZE];
    let longest = session_credential(&realm.head.id(), b"8 bytes.", &mut small);
    assert_eq!(longest.map(<[u8]>::len), Ok(SESSION_CREDENTIAL_SIZE));
    let refusal = session_credential(&realm.head.id(), b"9 bytes..", &mut small);
    assert_eq!(refusal, Err(Refusal::BadContent));

    // What is too long for a reader is too long, however large the buffer is.
    let others: Vec<Key<'_>> = (10..21).map(|number| key(&pair(number).1)).collect();
    let draft = Draft {
        holder: DraftHolder::Head {
            epoch: 1,
            keys: &others,
        },
        ..realm.draft_of_head(1)
    };
    let signer = Signer {
        key: &realm.root_key,
        random: &[1; 32],
    };
    assert_eq!(draft.sign(&[signer], &mut [0; 4096]), Err(Refusal::TooLong));
}

#[test]
fn whoever_signs_with_the_wrong_key_gets_something_that_nobody_accepts() {
    let realm = Realm::new();
    let trust = realm.trust(0);
    let head = sign(realm.draft_of_head(1), &realm.root_key);
    let node = sign(realm.draft_of_node(), &realm.records_key);
    assert!(trust.check_admitted(&head, &node).is_ok());

    // The name of the realm says which keys have to sign for a Head. For a node only a reader can
    // tell, and so whoever signs has to be one.
    let signer = Signer {
        key: &realm.records_key,
        random: &[9; 32],
    };
    let mut buffer = [0; MAX_SIZE];
    let refusal = realm.draft_of_head(1).sign(&[signer], &mut buffer);
    assert_eq!(refusal, Err(Refusal::OtherRealm));
    let wrong = sign(realm.draft_of_node(), &realm.root_key);
    let refusal = trust.check_admitted(&head, &wrong).unwrap_err();
    assert_eq!(refusal, Refusal::NotAuthentic);
}

#[test]
fn the_epoch_behind_a_node_is_that_of_its_head() {
    let realm = Realm::new();
    let head = sign(realm.draft_of_head(9), &realm.root_key);
    let node = sign(realm.draft_of_node(), &realm.records_key);
    for seen in [0, 8, 9] {
        let trust = realm.trust(seen);
        assert_eq!(trust.check_head(&head).unwrap().epoch(), 9);
        assert_eq!(trust.check_admitted(&head, &node).unwrap().epoch(), 9);
    }
}

#[test]
fn a_root_can_have_as_many_keys_as_fit() {
    let keys: Vec<Key<'_>> = (10..24).map(|number| key(&pair(number).1)).collect();
    let mut buffer = [0; 4096];
    let root = Root::write(&keys[..13], &mut buffer).unwrap();
    // Whoever has stored its bytes has the same root again.
    let again = Root::read(root.encoded()).unwrap();
    assert_eq!(
        (again.realm(), again.encoded()),
        (root.realm(), root.encoded())
    );
    let refusal = Root::write(&keys, &mut buffer).unwrap_err();
    assert_eq!(refusal, Refusal::TooLong);
    let refusal = Root::write(&keys, &mut buffer[..Root::MAX_SIZE]).unwrap_err();
    assert_eq!(refusal, Refusal::TooLong);
    let refusal = Root::write(&keys[..2], &mut buffer[..154]).unwrap_err();
    assert_eq!(refusal, Refusal::NoSpace { needed: 155 });
}

#[test]
fn nothing_is_made_that_a_reader_would_refuse() {
    let realm = Realm::new();
    let draft = realm.draft_of_node();
    let mut buffer = [0; MAX_SIZE];
    assert_eq!(draft.sign(&[], &mut buffer), Err(Refusal::Signatures));
    for size in [0, 31, 33] {
        let random = vec![1; size];
        let signer = Signer {
            key: &realm.records_key,
            random: &random,
        };
        assert_eq!(draft.sign(&[signer], &mut buffer), Err(Refusal::Failed));
    }
    let signer = Signer {
        key: &realm.records_key,
        random: &[1; 32],
    };
    let too_late = Draft {
        holder: DraftHolder::Client {
            signer: realm.head.id(),
            until: 1 << 63,
        },
        ..draft
    };
    let refusal = too_late.sign(&[signer], &mut buffer);
    assert_eq!(refusal, Err(Refusal::BadContent));
}

#[test]
fn other_records_can_use_the_general_part() {
    let realm = Realm::new();
    let head = sign(realm.draft_of_head(1), &realm.root_key);
    let kind = "application/x.nona.credential";
    let record = Record::read(&head, kind, head.len()).unwrap();
    assert!(!record.payload().is_empty());
    assert_eq!(record.verify(realm.root.keys()), Ok(()));
    let short = Record::read(&head, kind, head.len() - 1);
    assert_eq!(short.unwrap_err(), Refusal::TooLong);
    let other = Record::read(&head, "application/x.nona.lease", MAX_SIZE);
    assert_eq!(other.unwrap_err(), Refusal::Kind);

    // The keys of a Head, taken from its credential, check what the Head has signed.
    let trust = realm.trust(0);
    let head = trust.check_head(&head).unwrap();
    let Holder::Head { keys, .. } = head.holder() else {
        panic!("it is a Head");
    };
    let node = sign(realm.draft_of_node(), &realm.records_key);
    let record = Record::read(&node, kind, MAX_SIZE).unwrap();
    assert_eq!(record.verify(keys.clone()), Ok(()));
    let refusal = record.verify(realm.root.keys());
    assert_eq!(refusal, Err(Refusal::NotAuthentic));
}

#[test]
fn nothing_secret_is_printed() {
    let realm = Realm::new();
    let signer = Signer {
        key: &realm.root_key,
        random: &[0xab; 32],
    };
    assert_eq!(format!("{signer:?}"), "Signer(Esp256)");
    let head = sign(realm.draft_of_head(1), &realm.root_key);
    let shown = format!("{:?}", realm.trust(0).check_head(&head).unwrap());
    assert!(shown.contains(&realm.head.id().to_string()), "{shown}");
}

/// Two nodes shake hands, and each believes that the two are called like this.
fn shake_hands(node: [&[u8]; 2], head: [&[u8]; 2]) -> Result<(), EdhocRefusal> {
    let shared = SharedKey {
        name: b"\x07\x31",
        secret: &[42; 32],
    };
    let [of_node, of_head] = [node, head].map(|[a, b]| Credentials::new(a, b).unwrap());
    let mut wire = [0; Suite::MAX_MESSAGE_SIZE];
    let (mut node, message) = Sent1::new(Suite::Suite2, b"\x0a", &[1; 32], &mut wire)?;
    let head = Got1::new(Suite::Suite2, message)?;
    let (mut head, message) = head.answer(b"\x0b", &[2; 32], &mut wire)?;
    let (mut node, message) = node
        .receive(message)?
        .answer(&shared, &of_node, &mut wire)?;
    let message = head.read(message)?;
    let (_, message) = head
        .accept(&message, &shared, &of_head)?
        .answer(&mut wire)?;
    node.receive(message).map(drop)
}

/// Section 6: a handshake succeeds only if both mean the same two nodes, and these are named by
/// the keys in their credentials.
#[test]
fn a_handshake_belongs_to_the_nodes_in_the_credentials() {
    let realm = Realm::new();
    let trust = realm.trust(0);
    let head = sign(realm.draft_of_head(1), &realm.root_key);
    let node = sign(realm.draft_of_node(), &realm.records_key);
    let small = |id: Id| {
        let mut buffer = [0; 84];
        session_credential(&id, b"\x07\x31", &mut buffer)
            .unwrap()
            .to_vec()
    };
    // The Head knows its own key and has checked the credential of the node. The node knows its
    // own key, too, and has checked that of the Head.
    let at_head = [
        small(trust.check_admitted(&head, &node).unwrap().id()),
        small(realm.head.id()),
    ];
    let at_node = [
        small(realm.node.id()),
        small(trust.check_head(&head).unwrap().id()),
    ];
    let both = |pair: &[Vec<u8>; 2]| -> [Vec<u8>; 2] { pair.clone() };
    let shake = |a: [Vec<u8>; 2], b: [Vec<u8>; 2]| shake_hands([&a[0], &a[1]], [&b[0], &b[1]]);
    assert_eq!(shake(both(&at_node), both(&at_head)), Ok(()));

    // If the two were given a key, but one of them has the credential of somebody else, nothing
    // comes of it. So it does when a renewed credential has other tags: the names are the same.
    let stranger = small(key(&pair(5).1).id());
    let wrong = [stranger, at_head[1].clone()];
    assert_eq!(
        shake(both(&at_node), wrong),
        Err(EdhocRefusal::NotAuthentic)
    );
    let renewed = Draft {
        tags: &["hall", "kitchen"],
        ..realm.draft_of_node()
    };
    let renewed = sign(renewed, &realm.records_key);
    let renewed = trust.check_admitted(&head, &renewed).unwrap();
    assert!(renewed.has_tag("hall"));
    let at_head = [small(renewed.id()), at_head[1].clone()];
    assert_eq!(shake(both(&at_node), at_head), Ok(()));
}

/// Whatever arrives, the library gives an answer: any panic fails the test. What the answers have
/// to be is up to the vectors and to the comparison with the C side.
#[test]
fn everything_gets_an_answer() {
    let mut random = Random::new(setting("NONA_SEED", 7));
    let mut results: HashMap<String, u32> = HashMap::new();
    for _ in 0..setting("NONA_QUESTIONS", 3_000) {
        let answer = common::answer(&oddities::random_question(&mut random));
        let name = answer.strip_prefix("refused ").unwrap_or("accepted");
        *results.entry(name.into()).or_default() += 1;
    }
    for name in [
        "accepted",
        "too-long",
        "malformed",
        "kind",
        "bad-content",
        "other-realm",
        "role",
        "other-signer",
        "signatures",
        "not-authentic",
        "bad-key",
        "old-epoch",
        "withdrawn",
        "no-clock",
        "expired",
    ] {
        let count = results.get(name).copied().unwrap_or(0);
        assert!(count > 5, "{name}: {count} of {results:#?}");
    }
}
