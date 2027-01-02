// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `nona` and `nonad` say to each other, over a socket in the folder of the Head (ADR-0045).
//!
//! **Whoever can open the socket counts as the owner.** The folder can only be opened by the user
//! to whom it belongs, and that one could read the keys in it as well.
//!
//! Each connection is for one thing that the owner wants. `nona` sends one [`Ask`], and `nonad`
//! answers with one [`Reply`] or several, the last of which says that it is the last. In front of
//! each message stands its size in four bytes. These messages are no part of the specification:
//! both programs come from the same build, and a number at the beginning notices if they do not.
//!
//! There are no words in here, only numbers and what the owner has written. The words for people
//! are up to `nona`.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};

use nona_capability::Value;
use nona_cbor::{Value as Cbor, Writer};
use nona_proto::Reason;

use crate::Secret;
use crate::form::{self, Parts};

/// Goes up with every change of the messages.
const VERSION: i64 = 2;
/// No message is longer.
const MOST: usize = 1 << 20;

/// The name of the socket in the folder of the Head.
pub const SOCKET: &str = "socket";

/// A value that belongs to whoever has it.
#[derive(Clone, PartialEq, Eq)]
pub enum Owned {
    /// The node has no value here.
    Nothing,
    /// `true` or `false`.
    Truth(bool),
    /// An integer, or the number of a choice.
    Number(i64),
    /// Text. **If it is from a node, it must not get to a model,** and to a terminal only without
    /// its control characters.
    Text(String),
    /// Bytes. The same goes for them.
    Bytes(Vec<u8>),
}

/// As that of [`Value`]: shows no more than the size of text and bytes.
impl fmt::Debug for Owned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.value().fmt(f)
    }
}

impl Owned {
    /// A copy.
    pub fn of(value: &Value<'_>) -> Self {
        match *value {
            Value::Nothing => Owned::Nothing,
            Value::Truth(truth) => Owned::Truth(truth),
            Value::Number(number) => Owned::Number(number),
            Value::Text(text) => Owned::Text(text.to_owned()),
            Value::Bytes(bytes) => Owned::Bytes(bytes.to_owned()),
        }
    }

    /// What it is, for `nona-capability`.
    pub fn value(&self) -> Value<'_> {
        match self {
            Owned::Nothing => Value::Nothing,
            Owned::Truth(truth) => Value::Truth(*truth),
            Owned::Number(number) => Value::Number(*number),
            Owned::Text(text) => Value::Text(text),
            Owned::Bytes(bytes) => Value::Bytes(bytes),
        }
    }

    fn put(&self, writer: &mut Writer<'_>) {
        match self {
            Owned::Nothing => writer.null(),
            Owned::Truth(truth) => writer.bool(*truth),
            Owned::Number(number) => writer.int(*number),
            Owned::Text(text) => writer.text(text),
            Owned::Bytes(bytes) => writer.bytes(bytes),
        };
    }

    fn read(parts: &mut Parts<'_>) -> Option<Self> {
        Some(match parts.item()?.value() {
            Cbor::Null => Owned::Nothing,
            Cbor::Bool(truth) => Owned::Truth(truth),
            Cbor::Int(number) => Owned::Number(number),
            Cbor::Text(text) => Owned::Text(text.to_owned()),
            Cbor::Bytes(bytes) => Owned::Bytes(bytes.to_owned()),
            Cbor::Array(_) | Cbor::Map(_) => return None,
        })
    }
}

fn put_values(writer: &mut Writer<'_>, values: &[Owned]) {
    writer.array(values.len());
    values.iter().for_each(|value| value.put(writer));
}

/// What somebody wants from a capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Want {
    /// To know how it is.
    Read(u8),
    /// That a property has these values.
    Write(u8, Vec<Owned>),
    /// That the node does this, with these arguments.
    Invoke(u8, Vec<Owned>),
}

/// What the owner wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Who the Head is: [`Reply::Head`].
    Who,
    /// That it belongs to the realm with this root. The root has signed this credential for it.
    Join {
        /// The root of the realm, as a record.
        root: Vec<u8>,
        /// The credential of the Head.
        credential: Vec<u8>,
    },
    /// That this node belongs to the realm: [`Reply::Admitted`].
    Admit {
        /// What the owner calls it.
        name: String,
        /// Its groups.
        tags: Vec<String>,
        /// Its public key, as it stands in a record.
        key: Vec<u8>,
        /// What it offers.
        descriptor: Vec<u8>,
    },
    /// All nodes: one [`Reply::Node`] for each.
    Nodes,
    /// The node with this name.
    Node(String),
    /// Something from a capability of a node. The hash is that of the descriptor for which this was
    /// made. If another one has been approved since, it counts no more.
    Want {
        /// The name of the node.
        node: String,
        /// The hash of its descriptor.
        hash: [u8; 32],
        /// When they have said so, by the clock that both programs have on this computer
        /// (`nona-clock`). A command is good for ten seconds from then on, however long it takes to
        /// get to the Head.
        since: u64,
        /// What it is.
        want: Want,
    },
    /// To hear of every change of a node, or of one capability: [`Reply::State`], again and again.
    Follow {
        /// The name of the node.
        node: String,
        /// The number of the capability, or everything that can be followed.
        number: Option<u8>,
    },
    /// That the descriptor with this hash, which the owner has seen, takes the place of the one
    /// before.
    Approve {
        /// The name of the node.
        node: String,
        /// The hash of the new descriptor.
        hash: [u8; 32],
    },
    /// That the node with this name, or with this ID, does not belong to the realm any more. That
    /// is for good.
    Withdraw(String),
    /// The last lines of the log.
    Log(u32),
}

/// What there is to know about the Head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadView {
    /// Its public key for sessions, as it stands in a record. Its name follows from that.
    pub key: Vec<u8>,
    /// Its public key for the records that it signs.
    pub record_key: Vec<u8>,
    /// The root of its realm and its credential, if it has one.
    pub membership: Option<(Vec<u8>, Vec<u8>)>,
}

/// What a node gets when it is admitted.
#[derive(Clone, PartialEq, Eq)]
pub struct Admission {
    /// The root of the realm.
    pub root: Vec<u8>,
    /// The credential of the Head.
    pub head: Vec<u8>,
    /// Its own.
    pub credential: Vec<u8>,
    /// What the two call the key that they share.
    pub key_name: [u8; 2],
    /// The key itself. **Nobody but the two may know it.** Whoever passes it on forgets it.
    pub key: Secret,
    /// Where the Head listens.
    pub address: SocketAddrV4,
}

/// Without the key.
impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Admission({:?}, {})", self.key_name, self.address)
    }
}

/// How a node stands in the realm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// It can be used.
    InUse,
    /// It offers something else than the owner has approved, and waits for them. This is the
    /// descriptor that it shows.
    SetAside(Vec<u8>),
    /// The owner has approved what it offers, and it has not shown that since.
    Approved,
    /// The Head cannot use the descriptor that it shows. This is the name of the refusal.
    Unusable(String),
    /// The Head has no keys for it: its admission was interrupted, or a file is damaged.
    WithoutKeys,
    /// For good.
    Withdrawn,
    /// The owner has withdrawn it, but the Head could not store that. It is out as long as this
    /// Head runs, and then it is back.
    OutForNow,
}

/// What the Head knows about a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeView {
    /// What the owner calls it.
    pub name: String,
    /// Its ID.
    pub id: [u8; 32],
    /// Its groups.
    pub tags: Vec<String>,
    /// The approved descriptor.
    pub descriptor: Vec<u8>,
    /// How it stands in the realm.
    pub standing: Standing,
    /// How many milliseconds ago the Head has heard from it, if the two have a session.
    pub heard: Option<u64>,
    /// The node has not answered something, and the Head has heard nothing from it since.
    pub is_silent: bool,
    /// What the Head knows of its capabilities.
    pub states: Vec<(u8, State)>,
}

/// How a property or an event is, as far as the Head knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The values of a property, and how many milliseconds ago the Head has heard them.
    Values(Vec<Owned>, u64),
    /// How often an event has happened since the node was started, how many seconds ago the last
    /// one was when the node said so, and what it had to say. Then how many milliseconds ago the
    /// Head has heard that, and whether it was news.
    Event {
        /// How often.
        count: u64,
        /// How many seconds ago.
        seconds: u64,
        /// What the last one had to say.
        values: Vec<Owned>,
        /// How long ago the Head has heard it.
        age: u64,
        /// Whether it has happened since the message before.
        is_new: bool,
    },
    /// A command for this property has gone out, and the Head has not heard since how it is.
    OutOfDate,
}

/// Why something has not come of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// The node does not do it. This is the code of its answer, and the number of the reason.
    Refused {
        /// The code in one byte.
        code: u8,
        /// The number of the reason, if it gave one.
        reason: Option<u16>,
    },
    /// There was no answer in time.
    Silence,
    /// The node was started again.
    Restarted,
    /// The answer was not what the descriptor says. This is the name of the check that it has
    /// failed.
    Wrong(String),
    /// The Head has no session with the node, so it has not gone out.
    NotConnected,
    /// Something else was open with the node all the time, so it has not gone out.
    Busy,
    /// The node was set aside, withdrawn or admitted once more before that.
    Over,
    /// Whoever wanted it has left before it went out.
    Left,
    /// More than ten seconds had passed when the Head heard of it, so it has not gone out.
    Late,
    /// The two have a new session, and the Head has not asked for it in that one yet.
    NewSession,
}

/// In the few words of the specification, for the log.
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::Refused { code, reason } => {
                let (class, detail) = (code >> 5, code & 31);
                write!(f, "refused with {class}.{detail:02}")?;
                match reason.map(|number| (number, Reason::from_number(number))) {
                    Some((_, Some(reason))) => write!(f, " ({})", reason.name()),
                    Some((number, None)) => write!(f, " (reason {number})"),
                    None => Ok(()),
                }
            }
            Cause::Silence => f.write_str("no answer"),
            Cause::Restarted => f.write_str("the node was started again"),
            Cause::Wrong(name) => write!(f, "a wrong answer ({name})"),
            Cause::NotConnected => f.write_str("no session"),
            Cause::Busy => f.write_str("another request was open"),
            Cause::Over => f.write_str("the node is out"),
            Cause::Left => f.write_str("whoever wanted it is gone"),
            Cause::Late => f.write_str("too late"),
            Cause::NewSession => f.write_str("a new session"),
        }
    }
}

/// What has come of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The node has done it, or has begun. These are the results.
    Done(Vec<Owned>),
    /// Nothing has come of it, and nothing will.
    Nothing(Cause),
    /// Nobody knows whether it was carried out.
    Unknown(Cause),
}

/// Why the Head does not do what the owner wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The two programs are not from the same build, or the message makes no sense.
    Misunderstood,
    /// The Head does not belong to a realm yet.
    NoRealm,
    /// It belongs to another one already.
    HasRealm,
    /// A credential or a root is refused, or a key. This is the name of the refusal.
    Credential(String),
    /// A descriptor is refused. This is the name of the refusal.
    Descriptor(String),
    /// There is no node with this name.
    NoNode,
    /// Another node has this name.
    NameTaken,
    /// This is no name.
    NoName,
    /// This node belongs to the realm already.
    KnownNode,
    /// The key belongs to the root, or to a Head.
    KnownKey,
    /// The node was withdrawn, and that is for good.
    Withdrawn,
    /// The node offers something else, and waits for the owner.
    SetAside,
    /// The node is set aside until it shows the descriptor that the owner has approved.
    NotBack,
    /// The Head has no keys for this node.
    NoKeys,
    /// The node was admitted once more in the meantime.
    AdmittedAgain,
    /// Too many others are connected.
    TooMany,
    /// The approved descriptor does not allow this. This is the name of the refusal.
    NotOffered(String),
    /// The owner has seen another descriptor than the one that counts now.
    OtherDescriptor,
    /// Nothing waits for an approval.
    NothingWaits,
    /// It cannot be stored, so nothing has changed.
    NotStored,
    /// It cannot be stored. The node is out until this Head is started again, and not for good.
    NotWithdrawn,
}

/// In a few words, for the log.
impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (words, name) = match self {
            Why::Misunderstood => ("not understood", None),
            Why::NoRealm => ("the Head has no realm", None),
            Why::HasRealm => ("the Head belongs to another realm", None),
            Why::Credential(name) => ("a credential or a key is refused", Some(name)),
            Why::Descriptor(name) => ("the descriptor is refused", Some(name)),
            Why::NoNode => ("no such node", None),
            Why::NameTaken => ("the name is taken", None),
            Why::NoName => ("not a name", None),
            Why::KnownNode => ("admitted already", None),
            Why::KnownKey => ("the key of somebody else", None),
            Why::Withdrawn => ("withdrawn", None),
            Why::SetAside => ("set aside", None),
            Why::NotBack => ("set aside until it is back", None),
            Why::NoKeys => ("the Head has no keys for it", None),
            Why::AdmittedAgain => ("admitted once more in the meantime", None),
            Why::TooMany => ("too many connections", None),
            Why::NotOffered(name) => ("not offered", Some(name)),
            Why::OtherDescriptor => ("made for another descriptor", None),
            Why::NothingWaits => ("nothing waits for an approval", None),
            Why::NotStored => ("it cannot be stored", None),
            Why::NotWithdrawn => ("it cannot be stored that the node is withdrawn", None),
        };
        match name {
            Some(name) => write!(f, "{words} ({name})"),
            None => f.write_str(words),
        }
    }
}

/// What `nonad` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// There is nothing more to say. If the owner wanted something done, it is done.
    Done,
    /// It is not done.
    Refused(Why),
    /// Who the Head is.
    Head(HeadView),
    /// What the new node gets.
    Admitted(Admission),
    /// About a node.
    Node(Box<NodeView>),
    /// How a capability is.
    State(u8, State),
    /// The Head could not find out how a capability is.
    NoState(u8, Cause),
    /// What has come of a command.
    Outcome(Outcome),
    /// Some lines of the log. There can be more of them than a connection takes at once, so many of
    /// them go together.
    Lines(Vec<String>),
    /// The Head could not read what it has stored about a node: the ID, and why. The owner can
    /// still withdraw it.
    LeftOut(String, String),
}

impl Reply {
    /// Whether no other one comes after it.
    pub fn is_last(&self) -> bool {
        matches!(
            self,
            Reply::Done | Reply::Refused(_) | Reply::Head(_) | Reply::Admitted(_)
        )
    }
}

fn put_texts(writer: &mut Writer<'_>, texts: &[String]) {
    writer.array(texts.len());
    texts.iter().for_each(|text| _ = writer.text(text));
}

fn read_texts(parts: &mut Parts<'_>) -> Option<Vec<String>> {
    parts.list(|parts| parts.text().map(String::from))
}

impl Want {
    fn put(&self, writer: &mut Writer<'_>) {
        let (kind, number, values) = match self {
            Want::Read(number) => (1, number, &[][..]),
            Want::Write(number, values) => (2, number, &values[..]),
            Want::Invoke(number, values) => (3, number, &values[..]),
        };
        writer.array(3).int(kind).int((*number).into());
        put_values(writer, values);
    }

    fn read(mut parts: Parts<'_>) -> Option<Self> {
        let (kind, number) = (parts.int::<u8>()?, parts.int()?);
        let values = parts.list(Owned::read)?;
        parts.end()?;
        match kind {
            1 if values.is_empty() => Some(Want::Read(number)),
            2 => Some(Want::Write(number, values)),
            3 => Some(Want::Invoke(number, values)),
            _ => None,
        }
    }
}

impl Ask {
    /// As a message.
    pub fn write(&self) -> Secret {
        form::write(|writer| {
            let (number, count) = match self {
                Ask::Who => (1, 0),
                Ask::Join { .. } => (2, 2),
                Ask::Admit { .. } => (3, 4),
                Ask::Nodes => (4, 0),
                Ask::Node(_) => (5, 1),
                Ask::Want { .. } => (6, 4),
                Ask::Follow { .. } => (7, 2),
                Ask::Approve { .. } => (8, 2),
                Ask::Withdraw(_) => (9, 1),
                Ask::Log(_) => (10, 1),
            };
            writer.array(2 + count).int(VERSION).int(number);
            match self {
                Ask::Who | Ask::Nodes => {}
                Ask::Join { root, credential } => _ = writer.bytes(root).bytes(credential),
                Ask::Admit {
                    name,
                    tags,
                    key,
                    descriptor,
                } => {
                    put_texts(writer.text(name), tags);
                    writer.bytes(key).bytes(descriptor);
                }
                Ask::Node(name) | Ask::Withdraw(name) => _ = writer.text(name),
                Ask::Want {
                    node,
                    hash,
                    since,
                    want,
                } => {
                    writer.text(node).bytes(hash);
                    want.put(writer.int(i64::try_from(*since).unwrap_or(i64::MAX)));
                }
                Ask::Follow { node, number } => {
                    writer.text(node);
                    match number {
                        Some(number) => writer.array(1).int((*number).into()),
                        None => writer.null(),
                    };
                }
                Ask::Approve { node, hash } => _ = writer.text(node).bytes(hash),
                Ask::Log(count) => _ = writer.int((*count).into()),
            }
        })
    }

    /// `None` if it is no message of this version.
    pub fn read(message: &[u8]) -> Option<Self> {
        let mut parts = Parts::read(message)?;
        if parts.int::<i64>()? != VERSION {
            return None;
        }
        let ask = match parts.int::<u8>()? {
            1 => Ask::Who,
            2 => Ask::Join {
                root: parts.bytes()?.into(),
                credential: parts.bytes()?.into(),
            },
            3 => Ask::Admit {
                name: parts.text()?.into(),
                tags: read_texts(&mut parts)?,
                key: parts.bytes()?.into(),
                descriptor: parts.bytes()?.into(),
            },
            4 => Ask::Nodes,
            5 => Ask::Node(parts.text()?.into()),
            6 => Ask::Want {
                node: parts.text()?.into(),
                hash: *parts.exact()?,
                since: parts.int()?,
                want: Want::read(parts.parts()?)?,
            },
            7 => Ask::Follow {
                node: parts.text()?.into(),
                number: parts.maybe(|mut it| it.int())?,
            },
            8 => Ask::Approve {
                node: parts.text()?.into(),
                hash: *parts.exact()?,
            },
            9 => Ask::Withdraw(parts.text()?.into()),
            10 => Ask::Log(parts.int()?),
            _ => return None,
        };
        parts.end()?;
        Some(ask)
    }
}

impl State {
    fn put(&self, writer: &mut Writer<'_>) {
        // No Head hears anything that is so old, so nothing gets lost here.
        let int = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        match self {
            State::Values(values, age) => {
                put_values(writer.array(2).int(int(*age)), values);
            }
            State::Event {
                count,
                seconds,
                values,
                age,
                is_new,
            } => {
                writer.array(5).int(int(*age));
                put_values(writer, values);
                writer.int(int(*count)).int(int(*seconds)).bool(*is_new);
            }
            State::OutOfDate => _ = writer.array(0),
        }
    }

    fn read(mut parts: Parts<'_>) -> Option<Self> {
        if parts.clone().end().is_some() {
            return Some(State::OutOfDate);
        }
        let (age, values) = (parts.int()?, parts.list(Owned::read)?);
        if parts.clone().end().is_some() {
            return Some(State::Values(values, age));
        }
        let state = State::Event {
            values,
            age,
            count: parts.int()?,
            seconds: parts.int()?,
            is_new: parts.truth()?,
        };
        parts.end()?;
        Some(state)
    }
}

impl Cause {
    fn put(&self, writer: &mut Writer<'_>) {
        match self {
            Cause::Refused { code, reason } => {
                let reason = reason.unwrap_or(0);
                writer
                    .array(3)
                    .int(1)
                    .int((*code).into())
                    .int(reason.into())
            }
            Cause::Silence => writer.array(1).int(2),
            Cause::Restarted => writer.array(1).int(3),
            Cause::Wrong(name) => writer.array(2).int(4).text(name),
            Cause::NotConnected => writer.array(1).int(5),
            Cause::Busy => writer.array(1).int(6),
            Cause::Over => writer.array(1).int(7),
            Cause::Left => writer.array(1).int(8),
            Cause::Late => writer.array(1).int(9),
            Cause::NewSession => writer.array(1).int(10),
        };
    }

    fn read(mut parts: Parts<'_>) -> Option<Self> {
        let cause = match parts.int::<u8>()? {
            1 => Cause::Refused {
                code: parts.int()?,
                reason: Some(parts.int()?).filter(|&reason| reason > 0),
            },
            2 => Cause::Silence,
            3 => Cause::Restarted,
            4 => Cause::Wrong(parts.text()?.into()),
            5 => Cause::NotConnected,
            6 => Cause::Busy,
            7 => Cause::Over,
            8 => Cause::Left,
            9 => Cause::Late,
            10 => Cause::NewSession,
            _ => return None,
        };
        parts.end()?;
        Some(cause)
    }
}

impl Why {
    fn number(&self) -> i64 {
        match self {
            Why::Misunderstood => 1,
            Why::NoRealm => 2,
            Why::HasRealm => 3,
            Why::Credential(_) => 4,
            Why::Descriptor(_) => 5,
            Why::NoNode => 6,
            Why::NameTaken => 7,
            Why::NoName => 8,
            Why::KnownNode => 9,
            Why::KnownKey => 10,
            Why::Withdrawn => 11,
            Why::SetAside => 12,
            Why::NotOffered(_) => 13,
            Why::OtherDescriptor => 14,
            Why::NothingWaits => 15,
            Why::NotStored => 16,
            Why::NotWithdrawn => 17,
            Why::NotBack => 18,
            Why::AdmittedAgain => 19,
            Why::TooMany => 20,
            Why::NoKeys => 21,
        }
    }

    fn put(&self, writer: &mut Writer<'_>) {
        writer.array(2).int(self.number());
        match self {
            Why::Credential(name) | Why::Descriptor(name) | Why::NotOffered(name) => {
                writer.text(name)
            }
            _ => writer.null(),
        };
    }

    fn read(mut parts: Parts<'_>) -> Option<Self> {
        let number = parts.int::<u8>()?;
        let name = match parts.item()?.value() {
            Cbor::Text(name) => Some(name.to_owned()),
            Cbor::Null => None,
            _ => return None,
        };
        parts.end()?;
        Some(match (number, name) {
            (1, None) => Why::Misunderstood,
            (2, None) => Why::NoRealm,
            (3, None) => Why::HasRealm,
            (4, Some(name)) => Why::Credential(name),
            (5, Some(name)) => Why::Descriptor(name),
            (6, None) => Why::NoNode,
            (7, None) => Why::NameTaken,
            (8, None) => Why::NoName,
            (9, None) => Why::KnownNode,
            (10, None) => Why::KnownKey,
            (11, None) => Why::Withdrawn,
            (12, None) => Why::SetAside,
            (13, Some(name)) => Why::NotOffered(name),
            (14, None) => Why::OtherDescriptor,
            (15, None) => Why::NothingWaits,
            (16, None) => Why::NotStored,
            (17, None) => Why::NotWithdrawn,
            (18, None) => Why::NotBack,
            (19, None) => Why::AdmittedAgain,
            (20, None) => Why::TooMany,
            (21, None) => Why::NoKeys,
            _ => return None,
        })
    }
}

impl NodeView {
    fn put(&self, writer: &mut Writer<'_>) {
        writer.array(9).text(&self.name).bytes(&self.id);
        put_texts(writer, &self.tags);
        writer.bytes(&self.descriptor);
        match &self.standing {
            Standing::InUse => writer.int(1).null(),
            Standing::SetAside(shown) => writer.int(2).bytes(shown),
            Standing::Withdrawn => writer.int(3).null(),
            Standing::OutForNow => writer.int(4).null(),
            Standing::Approved => writer.int(5).null(),
            Standing::Unusable(name) => writer.int(6).text(name),
            Standing::WithoutKeys => writer.int(7).null(),
        };
        match self.heard {
            Some(heard) => writer
                .array(1)
                .int(i64::try_from(heard).unwrap_or(i64::MAX)),
            None => writer.null(),
        };
        writer.bool(self.is_silent).array(self.states.len());
        for (number, state) in &self.states {
            state.put(writer.array(2).int((*number).into()));
        }
    }

    fn read(mut parts: Parts<'_>) -> Option<Self> {
        let view = NodeView {
            name: parts.text()?.into(),
            id: *parts.exact()?,
            tags: read_texts(&mut parts)?,
            descriptor: parts.bytes()?.into(),
            standing: match (parts.int::<u8>()?, parts.item()?.value()) {
                (1, Cbor::Null) => Standing::InUse,
                (2, Cbor::Bytes(shown)) => Standing::SetAside(shown.into()),
                (3, Cbor::Null) => Standing::Withdrawn,
                (4, Cbor::Null) => Standing::OutForNow,
                (5, Cbor::Null) => Standing::Approved,
                (6, Cbor::Text(name)) => Standing::Unusable(name.into()),
                (7, Cbor::Null) => Standing::WithoutKeys,
                _ => return None,
            },
            heard: parts.maybe(|mut it| it.int())?,
            is_silent: parts.truth()?,
            states: parts.list(|parts| {
                let mut parts = parts.parts()?;
                Some((parts.int()?, State::read(parts.parts()?)?))
            })?,
        };
        parts.end()?;
        Some(view)
    }
}

impl Reply {
    /// As a message.
    pub fn write(&self) -> Secret {
        form::write(|writer| match self {
            Reply::Done => _ = writer.array(1).int(1),
            Reply::Refused(why) => why.put(writer.array(2).int(2)),
            Reply::Head(view) => {
                writer.array(4).int(3).bytes(&view.key);
                writer.bytes(&view.record_key);
                match &view.membership {
                    Some((root, credential)) => writer.array(2).bytes(root).bytes(credential),
                    None => writer.null(),
                };
            }
            Reply::Admitted(it) => {
                writer.array(8).int(4).bytes(&it.root).bytes(&it.head);
                writer.bytes(&it.credential).bytes(&it.key_name);
                writer.bytes(&it.key).bytes(&it.address.ip().octets());
                writer.int(it.address.port().into());
            }
            Reply::Node(view) => view.put(writer.array(2).int(5)),
            Reply::State(number, state) => {
                state.put(writer.array(3).int(6).int((*number).into()));
            }
            Reply::NoState(number, cause) => {
                cause.put(writer.array(3).int(7).int((*number).into()));
            }
            Reply::Outcome(outcome) => {
                writer.array(3).int(8);
                match outcome {
                    Outcome::Done(results) => put_values(writer.int(1), results),
                    Outcome::Nothing(cause) => cause.put(writer.int(2)),
                    Outcome::Unknown(cause) => cause.put(writer.int(3)),
                }
            }
            Reply::Lines(lines) => put_texts(writer.array(2).int(9), lines),
            Reply::LeftOut(id, why) => _ = writer.array(3).int(10).text(id).text(why),
        })
    }

    /// `None` if it is no message of this version.
    pub fn read(message: &[u8]) -> Option<Self> {
        let mut parts = Parts::read(message)?;
        let reply = match parts.int::<u8>()? {
            1 => Reply::Done,
            2 => Reply::Refused(Why::read(parts.parts()?)?),
            3 => Reply::Head(HeadView {
                key: parts.bytes()?.into(),
                record_key: parts.bytes()?.into(),
                membership: parts.maybe(|mut it| Some((it.bytes()?.into(), it.bytes()?.into())))?,
            }),
            4 => Reply::Admitted(Admission {
                root: parts.bytes()?.into(),
                head: parts.bytes()?.into(),
                credential: parts.bytes()?.into(),
                key_name: *parts.exact()?,
                key: Secret::from(&parts.exact::<32>()?[..]),
                address: SocketAddrV4::new(Ipv4Addr::from(*parts.exact()?), parts.int()?),
            }),
            5 => Reply::Node(Box::new(NodeView::read(parts.parts()?)?)),
            6 => Reply::State(parts.int()?, State::read(parts.parts()?)?),
            7 => Reply::NoState(parts.int()?, Cause::read(parts.parts()?)?),
            8 => Reply::Outcome(match parts.int::<u8>()? {
                1 => Outcome::Done(parts.list(Owned::read)?),
                2 => Outcome::Nothing(Cause::read(parts.parts()?)?),
                3 => Outcome::Unknown(Cause::read(parts.parts()?)?),
                _ => return None,
            }),
            9 => Reply::Lines(read_texts(&mut parts)?),
            10 => Reply::LeftOut(parts.text()?.into(), parts.text()?.into()),
            _ => return None,
        };
        parts.end()?;
        Some(reply)
    }
}

/// Sends a message, with its size in front.
pub fn send(to: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let size = u32::try_from(message.len()).map_err(|_| ErrorKind::InvalidInput)?;
    to.write_all(&size.to_be_bytes())?;
    to.write_all(message)?;
    to.flush()
}

/// Takes the next message. `None` if there is no other one.
pub fn receive(from: &mut impl Read) -> io::Result<Option<Secret>> {
    let mut size = [0; 4];
    match from.read_exact(&mut size) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let size = u32::from_be_bytes(size) as usize;
    if size > MOST {
        return Err(io::Error::new(ErrorKind::InvalidData, "it is too long"));
    }
    let mut message = Secret::new(size);
    from.read_exact(&mut message)?;
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values() -> Vec<Owned> {
        vec![
            Owned::Nothing,
            Owned::Truth(true),
            Owned::Number(-215),
            Owned::Text("a\u{1b}[2J".into()),
            Owned::Bytes(vec![0, 255]),
        ]
    }

    fn causes() -> Vec<Cause> {
        vec![
            Cause::Refused {
                code: 0x84,
                reason: Some(3),
            },
            Cause::Refused {
                code: 0xa0,
                reason: None,
            },
            Cause::Silence,
            Cause::Restarted,
            Cause::Wrong("type".into()),
            Cause::NotConnected,
            Cause::Busy,
            Cause::Over,
            Cause::Left,
            Cause::Late,
            Cause::NewSession,
        ]
    }

    #[test]
    fn whatever_the_owner_wants_arrives() {
        let node = || "lamp".to_owned();
        let hash = [7; 32];
        let want = |want| Ask::Want {
            node: node(),
            hash,
            since: 7,
            want,
        };
        for ask in [
            Ask::Who,
            Ask::Join {
                root: vec![1],
                credential: vec![2, 3],
            },
            Ask::Admit {
                name: "кухня".into(),
                tags: vec!["kitchen".into(), "light".into()],
                key: vec![4; 77],
                descriptor: vec![5; 114],
            },
            Ask::Nodes,
            Ask::Node(node()),
            want(Want::Read(1)),
            want(Want::Write(255, values())),
            want(Want::Invoke(3, Vec::new())),
            Ask::Follow {
                node: node(),
                number: None,
            },
            Ask::Follow {
                node: node(),
                number: Some(2),
            },
            Ask::Approve { node: node(), hash },
            Ask::Withdraw(node()),
            Ask::Log(20),
        ] {
            let message = ask.write();
            assert_eq!(Ask::read(&message).as_ref(), Some(&ask));
            // Neither a part of it nor more than that is a message.
            assert_eq!(Ask::read(&message[..message.len() - 1]), None);
            assert_eq!(Ask::read(&[&message[..], &[0]].concat()), None);
        }
        let mut other = Ask::Who.write();
        other[1] += 1; // the version
        assert_eq!(Ask::read(&other), None);
    }

    #[test]
    fn whatever_the_head_answers_arrives() {
        let event = State::Event {
            count: 2,
            seconds: 3,
            values: vec![Owned::Number(2)],
            age: 15,
            is_new: true,
        };
        let view = |standing, heard| {
            Reply::Node(Box::new(NodeView {
                name: "lamp".into(),
                id: [9; 32],
                tags: vec!["kitchen".into()],
                descriptor: vec![1, 2],
                standing,
                heard,
                is_silent: heard.is_some(),
                states: vec![
                    (1, State::Values(values(), 0)),
                    (2, State::OutOfDate),
                    (4, event.clone()),
                ],
            }))
        };
        let head = |membership| {
            Reply::Head(HeadView {
                key: vec![1; 77],
                record_key: vec![2; 77],
                membership,
            })
        };
        let mut replies = vec![
            Reply::Done,
            head(None),
            head(Some((vec![3], vec![4]))),
            Reply::Admitted(Admission {
                root: vec![1],
                head: vec![2],
                credential: vec![3],
                key_name: [4, 5],
                key: Secret::from(&[6; 32][..]),
                address: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 5683),
            }),
            view(Standing::InUse, Some(1)),
            view(Standing::SetAside(vec![1]), None),
            view(Standing::Approved, None),
            view(Standing::Unusable("version".into()), None),
            view(Standing::WithoutKeys, None),
            view(Standing::Withdrawn, None),
            view(Standing::OutForNow, None),
            Reply::LeftOut("5a".into(), "its file is damaged".into()),
            Reply::State(4, event.clone()),
            Reply::Outcome(Outcome::Done(values())),
            Reply::Lines(vec!["a line".into(), "another one".into()]),
        ];
        for cause in causes() {
            replies.push(Reply::NoState(1, cause.clone()));
            replies.push(Reply::Outcome(Outcome::Nothing(cause.clone())));
            replies.push(Reply::Outcome(Outcome::Unknown(cause)));
        }
        let name = || "version".to_owned();
        let whys = [
            Why::Misunderstood,
            Why::NoRealm,
            Why::HasRealm,
            Why::Credential(name()),
            Why::Descriptor(name()),
            Why::NoNode,
            Why::NameTaken,
            Why::NoName,
            Why::KnownNode,
            Why::KnownKey,
            Why::Withdrawn,
            Why::SetAside,
            Why::NotOffered(name()),
            Why::OtherDescriptor,
            Why::NothingWaits,
            Why::NotStored,
            Why::NotWithdrawn,
            Why::NotBack,
            Why::AdmittedAgain,
            Why::TooMany,
            Why::NoKeys,
        ];
        // If one is added, it has to be here as well.
        assert_eq!(whys.last().unwrap().number(), whys.len() as i64);
        replies.extend(whys.map(Reply::Refused));
        for reply in replies {
            let message = reply.write();
            assert_eq!(Reply::read(&message).as_ref(), Some(&reply));
            assert_eq!(Reply::read(&message[..message.len() - 1]), None);
        }
    }

    #[test]
    fn messages_follow_each_other() {
        let mut pipe = Vec::new();
        send(&mut pipe, b"one").unwrap();
        send(&mut pipe, b"").unwrap();
        let mut rest = &pipe[..];
        assert_eq!(receive(&mut rest).unwrap().unwrap()[..], *b"one");
        assert!(receive(&mut rest).unwrap().unwrap().is_empty());
        assert!(receive(&mut rest).unwrap().is_none());
        // It is cut, or announces more than anybody would send.
        assert!(receive(&mut &pipe[..5]).is_err());
        assert!(receive(&mut &[0xff; 8][..]).is_err());
    }

    #[test]
    fn the_log_gets_a_few_words() {
        let words: Vec<String> = causes().iter().map(Cause::to_string).collect();
        assert_eq!(words[0], "refused with 4.04 (other-descriptor)");
        assert_eq!(words[1], "refused with 5.00");
        assert_eq!(words[4], "a wrong answer (type)");
        let why = Why::NotOffered("method".into());
        assert_eq!(why.to_string(), "not offered (method)");
        assert_eq!(Why::SetAside.to_string(), "set aside");
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let admission = Admission {
            root: vec![],
            head: vec![],
            credential: vec![],
            key_name: [1, 2],
            key: Secret::from(&[0xab; 32][..]),
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1),
        };
        let shown = format!("{admission:?}");
        assert_eq!(shown, "Admission([1, 2], 127.0.0.1:1)");
        let text = Owned::Text("secret".into());
        assert_eq!(format!("{text:?}"), "Text(6 bytes)");
    }
}
