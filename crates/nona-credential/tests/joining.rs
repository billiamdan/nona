// SPDX-License-Identifier: MIT OR Apache-2.0

//! The rules by which a node joins over the cable and is reset (`spec/05-joining.md`), in every
//! order of events of a small world. No program follows them yet, so this is a model of both sides.
//! Each rule can be left out here, and then something goes wrong.
//!
//! - **What can happen.** There are a node and two Heads: that of its owner, and one of somebody
//!   else or of another realm. Every line that has ever crossed a cable arrives at any time, as
//!   often as wanted, or never. The password is mistyped, and the owner begins again. The power
//!   fails at any moment on either side, and both also start again without that. A write is
//!   interrupted, or the storage of the node says that it has failed. Then the old content is there,
//!   or the new one, and that one can be gone again after the next loss of power. In the network the
//!   two make handshakes (chapter 2, section 3.6), and their messages can get lost. The owner
//!   withdraws or resets the node at any moment.
//! - **A stranger** knows every line and every public key, and has a device and a key pair. They can
//!   seal an admission of their own to the key of the node. With a first key that they can read they
//!   make the first handshake, in the place of the node or of its Head.
//! - **What has to be true after every event** is in [`World::finds_a_fault`]. Above all, one more
//!   try that nobody disturbs brings the node and its Head together, and what the computer tells the
//!   owner is right.
//!
//! Not in here are the form of the lines, the checks of chapter 1, how the computer begins again by
//! itself (section 2.2), somebody who changes the answer to the first question, a Head that has lost
//! its keys, and what goes wrong at the Head during a handshake, which is a matter of chapter 2.
//! It is taken for granted that the cryptography holds: nobody computes a private key, and nobody
//! opens what is sealed for somebody else.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

use nona_testkit::setting;

/// The rules that can be left out.
#[derive(Clone, Copy, Debug)]
struct Rules {
    /// Section 3.1. The node stores its private key before anybody sees the public one.
    stores_its_pair_first: bool,
    /// Stage 5 begins with the next key, also if there is no session beside it.
    goes_by_the_next_key: bool,
    /// After a start the node writes once more what it has stored last, before it does anything
    /// else.
    writes_it_once_more: bool,
    /// Section 3.2. Nobody can foresee the number of the Head.
    draws_at_random: bool,
    /// The node has to sign the number.
    demands_a_proof: bool,
    /// It has to be that of the open question.
    wants_the_open_number: bool,
    /// The proof names the Head that has asked.
    names_the_head: bool,
    /// The proof names the descriptor.
    names_the_offer: bool,
    /// The proof names the fresh key of the node, to which its admission gets sealed.
    names_the_fresh_key: bool,
    /// The owner compares the digits.
    compares_the_digits: bool,
    /// Section 3.3. The computer seals the admission, so that only the node can open it.
    seals_the_admission: bool,
    /// The Head stores everything before the admission goes out ...
    stores_before_it_gives: bool,
    /// ... also if it has found it in its storage.
    stores_it_every_time: bool,
    /// The node stores all of an admission in one step. Without this rule it stores the key first
    /// and then the realm, as the program of Phase 0 does.
    stores_in_one_step: bool,
    /// The stage still has to be right at that moment.
    looks_at_the_stage_again: bool,
    /// Before that it has forgotten every handshake that is under way.
    forgets_the_handshakes: bool,
    /// If the storage says that it has failed, the node goes by what it finds there, also while it is
    /// being reset.
    goes_by_its_storage: bool,
    /// Section 4. The node takes an admission until the key from its first handshake is stored ...
    takes_another_one: bool,
    /// ... and none after that.
    takes_none_after_that: bool,
    /// The Head gives the same first key every time.
    gives_the_same_key: bool,
    /// It leaves the next key as it is.
    keeps_the_next_key: bool,
    /// It reads the keys of the node and stores them in one step, and nothing else changes them in
    /// between.
    reads_and_stores_at_once: bool,
    /// It refuses when it has no first key of this node any more ...
    refuses_in_the_end: bool,
    /// ... and not as soon as it has accepted message 3, as the program of Phase 0 does.
    refuses_not_sooner: bool,
    /// The node says that it has joined, and the Head still has the first key. Then the computer tells
    /// the owner that the node has another home: at once if this is the only key, and otherwise that
    /// it may be so, if the Head does not hear from the node for a while.
    notices_another_home: bool,
    /// For that it looks at the keys of the Head after the node has answered, and not before.
    looks_at_the_head_last: bool,
    /// Section 5.2. The node notes that it is being reset, and goes on with that after a start.
    notes_the_reset: bool,
    /// Then it starts again before it erases anything, so that nothing else is running ...
    starts_before_it_erases: bool,
    /// ... also if the storage says that it has failed, because the note can be there all the same.
    starts_after_a_failed_note: bool,
    /// The reset erases the key pair as well.
    erases_the_pair: bool,
    /// The reset clears the memory ...
    clears_the_memory: bool,
    /// ... and leaves that out only after a loss of power, which has done it already. A start alone
    /// has not ...
    knows_why_it_starts: bool,
    /// ... and only if everything had been erased before that. Otherwise the storage has read at
    /// this start what was left.
    notes_that_all_is_gone: bool,
}

const ALL_RULES: Rules = Rules {
    stores_its_pair_first: true,
    goes_by_the_next_key: true,
    writes_it_once_more: true,
    draws_at_random: true,
    demands_a_proof: true,
    wants_the_open_number: true,
    names_the_head: true,
    names_the_offer: true,
    names_the_fresh_key: true,
    compares_the_digits: true,
    seals_the_admission: true,
    stores_before_it_gives: true,
    stores_it_every_time: true,
    stores_in_one_step: true,
    looks_at_the_stage_again: true,
    forgets_the_handshakes: true,
    goes_by_its_storage: true,
    takes_another_one: true,
    takes_none_after_that: true,
    gives_the_same_key: true,
    keeps_the_next_key: true,
    reads_and_stores_at_once: true,
    refuses_in_the_end: true,
    refuses_not_sooner: true,
    notices_another_home: true,
    looks_at_the_head_last: true,
    notes_the_reset: true,
    starts_before_it_erases: true,
    starts_after_a_failed_note: true,
    erases_the_pair: true,
    clears_the_memory: true,
    knows_why_it_starts: true,
    notes_that_all_is_gone: true,
};

/// How much can happen, or how much has.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
struct Amount {
    /// How often an owner begins.
    tries: u8,
    /// How often the power fails.
    losses: u8,
    /// How often a side starts again without that. The memory stays as it is then.
    restarts: u8,
    /// How often the storage of the node says that it has failed.
    failures: u8,
    handshakes: u8,
    resets: u8,
    /// What the stranger does. If nothing of that can happen, a question and its answer are one
    /// event, because nothing depends on what comes between them.
    tricks: u8,
}

/// The Heads. The owner of the node has the first one.
const HEADS: [usize; 2] = [0, 1];

/// A key pair, and with it the name of a device. The node gets the next number with every pair that
/// it makes.
type Name = u8;
const STRANGER: Name = 0;

/// A number that this Head has drawn, or will draw.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Number(usize, u8);

/// A key that this Head shares with this device.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Key {
    head: usize,
    name: Name,
    count: u8,
    /// It comes from an admission, and not from a handshake.
    is_first: bool,
}

/// Who can open what is sealed to a fresh key. A device makes one for every proof.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum Opener {
    /// The node. It has made this key for its newest proof.
    Node,
    /// Nobody. The node does not have it any more.
    Nobody,
    Stranger,
    /// Only without a rule: nothing is sealed.
    Everybody,
}

/// What a device has signed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Proof {
    by: Name,
    number: Number,
    /// It names the descriptor that the device really has.
    offer: bool,
    /// Who has the fresh key that it names.
    opener: Opener,
    head: usize,
    /// The Head had drawn the number by then. Nobody in this world can see that.
    is_in_time: bool,
}

impl Proof {
    /// As a good device makes it when this Head has asked.
    fn new(by: Name, number: Number) -> Proof {
        Proof {
            by,
            number,
            offer: true,
            opener: match by {
                STRANGER => Opener::Stranger,
                _ => Opener::Node,
            },
            head: number.0,
            is_in_time: true,
        }
    }
}

/// What is in an admission.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Settings {
    key: Key,
    /// Otherwise it is mistyped.
    has_right_password: bool,
}

/// What crosses a cable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum Line {
    Question(usize, Number),
    /// Whose key it shows, and whether that one really has this descriptor.
    Answer(Name, bool, Proof),
    Admission(Settings, Opener),
}

/// What a Head has stored of a device.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
struct Entry {
    older: Option<Key>,
    newer: Option<Key>,
    /// How many keys there have been.
    count: u8,
    is_withdrawn: bool,
}

impl Entry {
    fn has(&self, key: Key) -> bool {
        self.older == Some(key) || self.newer == Some(key)
    }

    fn first_key(&self) -> Option<Key> {
        let mut keys = self.older.into_iter().chain(self.newer);
        keys.find(|key| key.is_first)
    }

    fn has_only_the_first_key(&self) -> bool {
        self.newer.is_some_and(|key| key.is_first)
    }

    fn makes_a_key(&mut self, head: usize, name: Name, is_first: bool) -> Key {
        self.count += 1;
        Key {
            head,
            name,
            count: self.count,
            is_first,
        }
    }
}

/// How far a Head has come with somebody at its cable. That is in its memory only.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Stage {
    Nothing,
    /// It has asked with this number. The owner has the node in the hand, or the device of the
    /// stranger, which can show any digits.
    Asks {
        number: Number,
        has_node: bool,
    },
    /// The owner looks at who has answered, and at a descriptor that is the right one or not.
    Shows {
        has_node: bool,
        name: Name,
        offer: bool,
        /// That one has signed the number and the right descriptor for this Head, and not before the
        /// Head had asked. Nobody in this world can see that.
        has_signed: bool,
        opener: Opener,
    },
    /// Only without a rule: this is not stored yet. The admission goes out after that, or it has gone
    /// out already.
    Stores(Name, Entry, Option<Line>),
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Head {
    entries: BTreeMap<Name, Entry>,
    /// What the next loss of power can bring back, because a write was interrupted.
    older: Option<(Name, Option<Entry>)>,
    stage: Stage,
    drawn: u8,
}

impl Head {
    /// A write that works.
    fn stores(&mut self, name: Name, entry: Entry) {
        self.entries.insert(name, entry);
        self.older.take_if(|(older, _)| *older == name);
    }
}

/// What a node finds at a start.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
struct Stored {
    pair: Option<Name>,
    settings: Option<Settings>,
    /// The session that has come out of the handshake with this key.
    session: Option<Key>,
    /// The realm of this Head.
    realm: Option<usize>,
    note: Option<Note>,
}

/// What a node that is being reset has noted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Note {
    Erases,
    HasErased,
}

impl Stored {
    /// A key or a password is in the storage.
    fn has_secrets(&self) -> bool {
        self.pair.is_some() || self.settings.is_some()
    }

    fn has_shaken_hands(&self) -> bool {
        self.settings.is_some_and(|it| !it.key.is_first)
    }

    /// Something is there, and something else that belongs to it is missing.
    fn is_damaged(&self) -> bool {
        match self.realm {
            Some(_) => self.pair.is_none() || self.settings.is_none(),
            None => self.has_shaken_hands() || (self.pair.is_none() && self.settings.is_some()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Doing {
    /// It waits for a question, or for an answer of its Head.
    Nothing,
    /// It writes once more what it has stored last.
    WritesOnceMore,
    StoresSettings(Settings),
    /// Only without a rule: the settings are stored already.
    StoresRealm(usize),
    /// This has come out of a handshake, and the session as well. That one has its own record.
    StoresNextKey(Key),
    StoresSession(Key),
    Resets,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Node {
    /// The key pair that it uses. Its display shows the digits of this one.
    name: Name,
    stored: Stored,
    /// What the next loss of power can bring back, because a write was interrupted or has failed.
    older: Option<Stored>,
    /// Only without a rule: the storage has failed, and the node goes by this instead.
    memory: Option<Stored>,
    /// Only without a rule: the stage was right when this arrived, and the other checks are not
    /// done yet.
    checks: Option<Settings>,
    doing: Doing,
    /// The Head has accepted message 3, and this comes out of the handshake.
    next_key: Option<Key>,
    /// Message 4 is here, and the node stores what has come out, as often as it takes.
    has_result: bool,
    /// The storage has failed with the key of the first handshake. So the node does not know
    /// whether it is there.
    is_unsure: bool,
    /// Only without a rule: what something else has that still runs while the node is reset, such as
    /// the library of the radio. It can store that once more.
    copy: Option<Settings>,
    /// Keys from before a reset are still in its memory.
    remembers: bool,
    /// It takes its memory for clear. So a reset need not do that.
    has_clear_memory: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct World {
    node: Node,
    heads: [Head; 2],
    lines: BTreeSet<Line>,
    /// The last key pair that the node has made.
    last_pair: Name,
    /// The last one that its owner wanted to be gone, and the last one that was to go for good.
    last_wish: Name,
    last_reset: Name,
    /// Only without a rule: at this Head the computer has found only the first key of this node, and
    /// waits for its answer.
    has_looked: Option<(usize, Name)>,
    so_far: Amount,
    /// What an admission has made wrong.
    fault: Option<&'static str>,
}

/// Something that happens, and how things are after it.
type Event = (&'static str, World);

impl Node {
    /// What it goes by.
    fn knows(&self) -> &Stored {
        self.memory.as_ref().unwrap_or(&self.stored)
    }

    /// If it is not sure of its first handshake, it has not used what came out of it, so the Head
    /// still has the first key.
    fn has_joined(&self, rules: Rules) -> bool {
        let it = self.knows();
        let is_there = match rules.goes_by_the_next_key {
            true => it.has_shaken_hands(),
            false => it.session.is_some(),
        };
        is_there && !self.is_unsure
    }

    /// Whether it can be admitted.
    fn is_free(&self, rules: Rules) -> bool {
        let takes_it = match (self.knows().realm, self.has_joined(rules)) {
            (None, _) => true,
            (Some(_), false) => rules.takes_another_one,
            (Some(_), true) => !rules.takes_none_after_that,
        };
        self.doing == Doing::Nothing && !self.knows().is_damaged() && takes_it
    }

    fn forgets_its_handshake(&mut self) {
        (self.next_key, self.has_result, self.is_unsure) = (None, false, false);
    }

    /// A write that works.
    fn writes(&mut self, change: impl Fn(&mut Stored)) {
        change(&mut self.stored);
        for other in [&mut self.older, &mut self.memory] {
            other.iter_mut().for_each(&change);
            other.take_if(|other| *other == self.stored);
        }
    }
}

impl World {
    fn new() -> World {
        let head = Head {
            entries: BTreeMap::new(),
            older: None,
            stage: Stage::Nothing,
            drawn: 0,
        };
        World {
            node: Node {
                name: 1,
                stored: Stored::default(),
                older: None,
                memory: None,
                checks: None,
                doing: Doing::Nothing,
                next_key: None,
                has_result: false,
                is_unsure: false,
                copy: None,
                remembers: false,
                has_clear_memory: false,
            },
            heads: [head.clone(), head],
            lines: BTreeSet::new(),
            last_pair: 1,
            last_wish: STRANGER,
            last_reset: STRANGER,
            has_looked: None,
            so_far: Amount::default(),
            fault: None,
        }
    }

    /// The same world, after this has changed in it.
    fn after(&self, change: impl FnOnce(&mut World)) -> World {
        let mut world = self.clone();
        change(&mut world);
        world
    }

    fn entry(&self, head: usize, name: Name) -> Entry {
        let entry = self.heads[head].entries.get(&name);
        entry.copied().unwrap_or_default()
    }

    // The cable

    fn asks(&self, head: usize, has_node: bool) -> World {
        self.after(|world| {
            world.so_far.tries += 1;
            world.heads[head].drawn += 1;
            let number = Number(head, world.heads[head].drawn);
            world.heads[head].stage = Stage::Asks { number, has_node };
            world.lines.insert(Line::Question(head, number));
        })
    }

    /// What the node answers to this question. It remembers nothing of that but its fresh key, and
    /// that one takes the place of the one before.
    fn answers(&self, rules: Rules, head: usize, number: Number) -> Option<(Line, World)> {
        let node = &self.node;
        let is_stored = node.stored.pair == Some(node.name) || !rules.stores_its_pair_first;
        let proof = Proof {
            head,
            is_in_time: number.1 <= self.heads[number.0].drawn,
            ..Proof::new(node.name, number)
        };
        let line = Line::Answer(node.name, true, proof);
        (node.is_free(rules) && is_stored).then(|| {
            let world = self.after(|world| {
                world.forgets_its_fresh_key();
                world.lines.insert(line);
            });
            (line, world)
        })
    }

    /// The node does not have its fresh key any more, and nobody can open what is sealed to it.
    fn forgets_its_fresh_key(&mut self) {
        let after_that = |opener| match opener {
            Opener::Node => Opener::Nobody,
            _ => opener,
        };
        let lines = self.lines.iter().filter_map(|line| match *line {
            Line::Admission(_, Opener::Node) => None,
            Line::Answer(name, offer, proof) => {
                let opener = after_that(proof.opener);
                Some(Line::Answer(name, offer, Proof { opener, ..proof }))
            }
            line => Some(line),
        });
        self.lines = lines.collect();
        for head in &mut self.heads {
            match &mut head.stage {
                Stage::Shows { opener, .. } => *opener = after_that(*opener),
                Stage::Stores(_, _, line) => {
                    line.take_if(|line| matches!(line, Line::Admission(_, Opener::Node)));
                }
                _ => {}
            }
        }
    }

    /// This Head gets an answer, and shows it to its owner if nothing is wrong with it.
    fn hears(&self, rules: Rules, head: usize, answer: Line) -> Option<World> {
        let (Stage::Asks { number, has_node }, Line::Answer(name, offer, proof)) =
            (self.heads[head].stage, answer)
        else {
            return None;
        };
        let is_right = proof.by == name
            && (proof.number == number || !rules.wants_the_open_number)
            && (proof.head == head || !rules.names_the_head)
            && (proof.offer == offer || !rules.names_the_offer);
        let right = Proof::new(name, number);
        let has_signed = self.lines.iter().any(|line| match *line {
            Line::Answer(by, true, signed) => {
                let opener = right.opener;
                by == name && Proof { opener, ..signed } == right
            }
            _ => false,
        });
        let shows = Stage::Shows {
            has_node,
            name,
            offer,
            has_signed,
            opener: proof.opener,
        };
        (is_right || !rules.demands_a_proof)
            .then(|| self.after(|world| world.heads[head].stage = shows))
    }

    /// What the Head stores if it admits this device, and the key that it gives. None if it
    /// refuses.
    fn admits(&self, rules: Rules, head: usize, name: Name) -> Option<(Entry, Key)> {
        let mut entry = self.entry(head, name);
        let first_key = entry.first_key();
        let is_too_late = entry.newer.is_some() && first_key.is_none();
        let has_shaken_hands = entry.newer.is_some_and(|key| !key.is_first);
        if entry.is_withdrawn
            || (is_too_late && rules.refuses_in_the_end)
            || (has_shaken_hands && !rules.refuses_not_sooner)
        {
            return None;
        }
        let key = match first_key {
            Some(key) if rules.gives_the_same_key => key,
            _ => entry.makes_a_key(head, name, true),
        };
        if first_key != Some(key) || !rules.keeps_the_next_key {
            (entry.older, entry.newer) = (None, Some(key));
        }
        Some((entry, key))
    }

    /// The owner sees who has answered, and agrees if the digits are right.
    fn agrees(&self, rules: Rules, head: usize, has_right_password: bool) -> Vec<Event> {
        let Stage::Shows {
            has_node,
            name,
            offer,
            has_signed,
            opener,
        } = self.heads[head].stage
        else {
            return Vec::new();
        };
        let is_another = has_node && name != self.node.name;
        let admitted = self.admits(rules, head, name);
        let Some((entry, key)) = admitted.filter(|_| !is_another || !rules.compares_the_digits)
        else {
            return Vec::new();
        };

        let fault = if is_another {
            Some("admitted: another device than the one in the hand of the owner")
        } else if name != STRANGER && !offer {
            Some("admitted: with a descriptor that the node does not have")
        } else if name != STRANGER && !has_signed {
            Some("admitted: a node that has not signed for this Head since it has asked")
        } else {
            None
        };
        let settings = Settings {
            key,
            has_right_password,
        };
        let opener = match rules.seals_the_admission {
            true => opener,
            false => Opener::Everybody,
        };
        let line = (opener != Opener::Nobody).then_some(Line::Admission(settings, opener));
        let agreed = self.after(|world| {
            world.fault = fault;
            world.heads[head].stage = Stage::Nothing;
        });
        if !rules.stores_before_it_gives {
            let world = agreed.after(|world| {
                world.heads[head].stage = Stage::Stores(name, entry, None);
                world.lines.extend(line);
            });
            return vec![("the admission goes out", world)];
        }
        if !rules.reads_and_stores_at_once {
            let stage = Stage::Stores(name, entry, line);
            let world = agreed.after(|world| world.heads[head].stage = stage);
            return vec![("the Head has read the keys of the node", world)];
        }

        // First the node is stored, and then its key. The Head can be interrupted after the first
        // one, and in the middle of the second one.
        let found = self.heads[head].entries.get(&name).copied();
        let only_node = agreed.after(|world| {
            world.so_far.losses += 1;
            world.heads[head].stores(name, self.entry(head, name));
        });
        let mut next = vec![("the Head stores the node, and its power fails", only_node)];
        if found != Some(entry) {
            let unsure = agreed.after(|world| {
                world.heads[head].entries.insert(name, entry);
                world.heads[head].older = Some((name, found));
            });
            next.push((
                "the power of the Head fails while it stores the key",
                unsure.after(|world| world.so_far.losses += 1),
            ));
            next.push((
                "the Head starts again while it stores the key",
                unsure.after(|world| world.so_far.restarts += 1),
            ));
        }
        let admitted = agreed.after(|world| {
            if found != Some(entry) || rules.stores_it_every_time {
                world.heads[head].stores(name, entry);
            }
            world.lines.extend(line);
        });
        next.push(("the Head admits the node", admitted));
        next
    }

    fn takes(&self, rules: Rules, settings: Settings, opener: Opener) -> Option<World> {
        let node = &self.node;
        let can_open_it = matches!(opener, Opener::Node | Opener::Everybody);
        let is_mine = settings.key.name == node.name && node.stored.pair == Some(node.name);
        (node.is_free(rules) && can_open_it && is_mine).then(|| {
            let mut world = self.clone();
            world.forgets_its_fresh_key();
            world.begins_to_store(rules, settings)
        })
    }

    fn begins_to_store(&self, rules: Rules, settings: Settings) -> World {
        self.after(|world| {
            world.node.doing = Doing::StoresSettings(settings);
            world.node.checks = None;
            if rules.forgets_the_handshakes {
                world.node.forgets_its_handshake();
            }
        })
    }

    // What the node stores

    /// The node writes its next record.
    fn stores(&self, rules: Rules) -> Option<World> {
        let mut world = self.clone();
        let (node, doing) = (&mut world.node, self.node.doing);
        node.doing = Doing::Nothing;
        match doing {
            Doing::Nothing | Doing::Resets => return None,
            Doing::WritesOnceMore => {
                // Only what came last. What was there before that had to be sure already.
                let found = node.stored;
                node.writes(|it| match (found.note, found.realm) {
                    (Some(_), _) => it.note = found.note,
                    (None, None) => (it.pair, it.note) = (found.pair, None),
                    (None, realm) => {
                        (it.realm, it.settings, it.session) = (realm, found.settings, found.session)
                    }
                });
                if found.note.is_some() {
                    world.last_reset = node.name;
                }
                world.goes_on();
            }
            Doing::StoresSettings(settings) => {
                let realm = rules.stores_in_one_step.then_some(settings.key.head);
                node.writes(|it| {
                    (it.settings, it.session) = (Some(settings), None);
                    it.realm = realm.or(it.realm);
                });
                if realm.is_none() {
                    node.doing = Doing::StoresRealm(settings.key.head);
                }
            }
            Doing::StoresRealm(head) => node.writes(|it| it.realm = Some(head)),
            Doing::StoresNextKey(key) => {
                let settings = Some(Settings {
                    key,
                    has_right_password: true,
                });
                node.writes(|it| it.settings = settings);
                node.is_unsure = false;
                node.doing = Doing::StoresSession(key);
            }
            Doing::StoresSession(key) => {
                node.writes(|it| it.session = Some(key));
                node.forgets_its_handshake();
            }
        }
        Some(world)
    }

    /// Everything that changes what the node has stored, if it works.
    fn writes(&self, rules: Rules, most: Amount) -> Vec<Event> {
        let node = &self.node;
        let mut next = self.goes_on_with_the_reset(rules);
        if node.stored.pair.is_none() && node.doing == Doing::Nothing && !node.stored.is_damaged() {
            let world = self.after(|it| it.node.writes(|stored| stored.pair = Some(node.name)));
            next.push(("the node stores its key pair", world));
        }
        next.extend(
            self.stores(rules)
                .map(|world| ("the node stores it", world)),
        );
        if node.copy.is_some() && node.stored.settings.is_none() {
            let world = self.after(|it| it.node.writes(|stored| stored.settings = node.copy));
            next.push(("something else stores its copy", world));
        }
        if self.so_far.resets < most.resets && node.doing != Doing::Resets {
            let world = self.after(|world| world.so_far.resets += 1);
            next.push(("the owner resets the node", world.is_reset(rules)));
        }
        next
    }

    /// This write has not come to its end, and the storage shows what it was to bring. The next
    /// loss of power can bring back what was there before.
    fn reads(&self, written: &World) -> World {
        self.after(|world| {
            let node = &mut world.node;
            node.older.get_or_insert(node.stored);
            node.stored = written.node.stored;
            world.last_wish = written.last_wish;
            world.so_far.resets = written.so_far.resets;
        })
    }

    /// The storage says that it has failed. What it was to bring is there all the same, or not.
    fn fails(&self, rules: Rules, written: &World) -> [Event; 2] {
        let is_the_note = written.node.doing == Doing::Resets && self.node.doing != Doing::Resets;
        let failed = |world: World| {
            let world = world.after(|world| world.so_far.failures += 1);
            match self.node.doing {
                // It starts again, whatever it was doing when the owner has reset it.
                _ if is_the_note => world.is_started(rules, false).after(|world| {
                    let still_runs = !rules.starts_after_a_failed_note;
                    world.node.copy = self.node.stored.settings.filter(|_| still_runs);
                }),
                // Chapter 2, section 3.6: it writes the same once more later. A node that has
                // stored an earlier handshake has joined, whatever comes of this.
                Doing::StoresNextKey(_) => world.after(|world| {
                    world.node.doing = Doing::Nothing;
                    world.node.is_unsure = !self.node.has_joined(rules);
                }),
                Doing::StoresSession(_) => world.after(|world| world.node.doing = Doing::Nothing),
                Doing::StoresSettings(_) if !rules.goes_by_its_storage => world.after(|world| {
                    world.node.doing = Doing::Nothing;
                    world.node.memory = Some(*self.node.knows());
                }),
                Doing::Resets if !rules.goes_by_its_storage => {
                    world.after(|world| world.node.memory = Some(*written.node.knows()))
                }
                _ => world.begins_anew(rules),
            }
        };
        [
            ("the storage fails", failed(self.clone())),
            (
                "the storage fails, but this is there",
                failed(self.reads(written)),
            ),
        ]
    }

    /// The node starts again. What it has stored is there, or what was there before the last write.
    fn starts_again(&self, rules: Rules, has_lost_power: bool) -> Vec<Event> {
        let started = |world: &World| {
            let counted = world.after(|world| match has_lost_power {
                true => world.so_far.losses += 1,
                false => world.so_far.restarts += 1,
            });
            counted.is_started(rules, has_lost_power)
        };
        if !has_lost_power {
            return vec![("the node starts again", started(self))];
        }
        let mut next = vec![("the power of the node fails", started(self))];
        if let Some(older) = self.node.older {
            let world = self.after(|it| (it.node.stored, it.node.older) = (older, None));
            next.push((
                "the power of the node fails, and its last write is gone",
                started(&world),
            ));
        }
        next
    }

    /// What a start does. The storage looks at every record, also at what is left of one, and the
    /// memory stays as it is, unless the power was gone.
    fn is_started(&self, rules: Rules, has_lost_power: bool) -> World {
        let started = self.after(|world| {
            let node = &mut world.node;
            let was_there = node.older.is_some_and(|it| it.has_secrets());
            let is_left = node.stored.has_secrets() || was_there;
            let note = node.stored.note;
            node.remembers = (note.is_some() && is_left) || (node.remembers && !has_lost_power);
            node.has_clear_memory = (has_lost_power || !rules.knows_why_it_starts)
                && (note == Some(Note::HasErased) || !rules.notes_that_all_is_gone);
        });
        started.begins_anew(rules)
    }

    /// The node goes by what its storage has, and by nothing else.
    fn begins_anew(&self, rules: Rules) -> World {
        self.after(|world| {
            world.forgets_its_fresh_key();
            let node = &mut world.node;
            node.forgets_its_handshake();
            (node.memory, node.checks, node.copy) = (None, None, None);
            node.doing = Doing::WritesOnceMore;
            if node.older.is_none() || !rules.writes_it_once_more {
                world.goes_on();
            }
        })
    }

    fn goes_on(&mut self) {
        self.node.doing = Doing::Resets;
        if self.node.stored.note.is_none() {
            self.node.doing = Doing::Nothing;
            self.makes_a_pair();
        }
    }

    /// If there is none. It is not stored yet.
    fn makes_a_pair(&mut self) {
        if self.node.stored.pair.is_none() && !self.node.stored.is_damaged() {
            self.last_pair += 1;
            self.node.name = self.last_pair;
        }
    }

    // The network

    /// The node is in its network, and looks for this Head with this key.
    fn looks_for(&self) -> Option<(usize, Key)> {
        let (node, it) = (&self.node, self.node.knows());
        let (head, settings) = (it.realm?, it.settings?);
        let is_ready = node.doing == Doing::Nothing
            && node.next_key.is_none()
            && settings.has_right_password
            && !it.is_damaged();
        is_ready.then_some((head, settings.key))
    }

    /// The Head accepts message 3, and stores the next key beside the one that the node has used.
    fn message_3(&self) -> Option<World> {
        let (head, key) = self.looks_for()?;
        let mut entry = self.entry(head, self.node.name);
        entry.has(key).then(|| {
            self.after(|world| {
                let next_key = entry.makes_a_key(head, key.name, false);
                (entry.older, entry.newer) = (Some(key), Some(next_key));
                world.heads[head].stores(key.name, entry);
                world.node.next_key = Some(next_key);
                world.so_far.handshakes += 1;
            })
        })
    }

    /// Message 4 arrives, or the node tries once more to store what has come out.
    fn message_4(&self) -> Option<World> {
        let next_key = self.node.next_key?;
        (self.node.doing == Doing::Nothing).then(|| {
            self.after(|world| {
                world.node.has_result = true;
                world.node.doing = Doing::StoresNextKey(next_key);
            })
        })
    }

    /// The Head accepts the first message under the new session, and the older key goes.
    fn first_message(&self) -> Option<World> {
        let (head, key) = self.looks_for()?;
        let entry = self.entry(head, key.name);
        let is_sent = self.node.knows().session == Some(key);
        (is_sent && entry.older.is_some() && entry.newer == Some(key)).then(|| {
            self.after(|world| {
                let entry = Entry {
                    older: None,
                    ..entry
                };
                world.heads[head].stores(key.name, entry);
            })
        })
    }

    // The reset

    fn is_reset(&self, rules: Rules) -> World {
        self.after(|world| {
            world.forgets_its_fresh_key();
            let node = &mut world.node;
            node.doing = Doing::Resets;
            node.forgets_its_handshake();
            (node.memory, node.checks) = (None, None);
            node.copy = node
                .stored
                .settings
                .filter(|_| !rules.starts_before_it_erases);
            node.remembers |= node.stored.has_secrets();
            node.has_clear_memory = false;
            world.last_wish = node.name;
            if rules.notes_the_reset {
                node.writes(|it| it.note = Some(Note::Erases));
                world.last_reset = node.name;
            }
        })
    }

    /// Everything goes, in any order, also what the node does not find any more. When nothing is
    /// left and the memory is clear, the note goes, and the node is another one.
    fn goes_on_with_the_reset(&self, rules: Rules) -> Vec<Event> {
        let node = &self.node;
        if node.doing != Doing::Resets {
            return Vec::new();
        }
        let has = |what: fn(&Stored) -> bool| what(node.knows()) || node.older.iter().any(what);
        let erased = |change: fn(&mut Stored)| {
            self.after(|world| {
                world.node.writes(change);
                world.last_reset = world.node.name;
            })
        };
        let mut next = Vec::new();
        if has(|it| it.pair.is_some()) && rules.erases_the_pair {
            next.push(("the key pair is erased", erased(|it| it.pair = None)));
        }
        if has(|it| it.settings.is_some() || it.session.is_some()) {
            let change = |it: &mut Stored| (it.settings, it.session) = (None, None);
            next.push(("the settings are erased", erased(change)));
        }
        if has(|it| it.realm.is_some()) {
            next.push(("the realm is erased", erased(|it| it.realm = None)));
        }
        if !next.is_empty() {
            return next;
        }
        if node.knows().note == Some(Note::Erases) {
            let world = erased(|it| it.note = Some(Note::HasErased));
            vec![("the node notes that all of it is gone", world)]
        } else if rules.clears_the_memory && !node.has_clear_memory {
            let world = self.after(|world| {
                (world.node.remembers, world.node.has_clear_memory) = (false, true);
            });
            vec![("the memory is cleared", world)]
        } else {
            let mut world = erased(|it| it.note = None);
            world.goes_on();
            vec![("the reset is over", world)]
        }
    }

    fn is_withdrawn(&self, head: usize, name: Name) -> World {
        self.after(|world| {
            let entry = Entry {
                is_withdrawn: true,
                ..Entry::default()
            };
            world.heads[head].stores(name, entry);
        })
    }

    /// The names that were reset, and the Heads that still know them.
    fn old_names(&self) -> Vec<(usize, Name)> {
        let is_old = |head: usize, name: Name| {
            self.entry(head, name) != Entry::default() && !self.entry(head, name).is_withdrawn
        };
        let names = STRANGER + 1..=self.last_reset;
        let all = names.flat_map(|name| HEADS.map(|head| (head, name)));
        all.filter(|(head, name)| is_old(*head, *name)).collect()
    }

    /// What a stranger can do at the cable of the first Head, and at that of the node.
    fn tricks(&self, rules: Rules) -> Vec<Event> {
        let [head, other] = HEADS;
        let mut next = Vec::new();
        let mut says = |what, line| {
            if !self.lines.contains(&line) {
                let world = self.after(|world| world.lines.extend([line]));
                next.push((what, world));
            }
        };
        if !rules.draws_at_random {
            let number = Number(head, self.heads[head].drawn + 1);
            let line = Line::Question(head, number);
            says("a stranger asks with the next number of the Head", line);
        }
        if let Stage::Asks { number, .. } = self.heads[head].stage {
            let line = Line::Question(other, number);
            says("the other Head asks with the same number", line);
            let proof = Proof::new(STRANGER, number);
            let line = Line::Answer(STRANGER, true, proof);
            says("a stranger answers", line);
            let line = Line::Answer(self.node.name, true, proof);
            says("a stranger shows the key of the node", line);
        }
        for line in &self.lines {
            let Line::Answer(name, offer, proof) = *line else {
                continue;
            };
            let line = Line::Answer(name, false, proof);
            says("a stranger puts another descriptor there", line);
            if !rules.names_the_fresh_key {
                let opener = Opener::Stranger;
                let line = Line::Answer(name, offer, Proof { opener, ..proof });
                says("a stranger puts a fresh key of their own there", line);
            }
        }
        next.extend(self.gives_its_own(rules));
        next
    }

    /// A stranger has the other Head, and seals an admission of their own to the key of the node.
    fn gives_its_own(&self, rules: Rules) -> Option<Event> {
        let [_, other] = HEADS;
        let name = self.node.name;
        let is_asked = self.lines.iter().any(|line| match line {
            Line::Answer(_, _, proof) => proof.opener == Opener::Node,
            _ => false,
        });
        let (entry, key) = self.admits(rules, other, name).filter(|_| is_asked)?;
        let settings = Settings {
            key,
            has_right_password: true,
        };
        let world = self.after(|world| {
            world.heads[other].stores(name, entry);
            let line = Line::Admission(settings, Opener::Node);
            world.lines.insert(line);
        });
        Some(("a stranger gives the node an admission of their own", world))
    }

    /// What a stranger does in the network, with a first key that they can read at the cable.
    fn poses(&self) -> Vec<Event> {
        let mut next = Vec::new();
        for line in &self.lines {
            let Line::Admission(Settings { key, .. }, opener) = *line else {
                continue;
            };
            if key.name == STRANGER || opener == Opener::Node {
                continue;
            }
            let mut entry = self.entry(key.head, key.name);
            if entry.has(key) {
                let next_key = entry.makes_a_key(key.head, key.name, false);
                (entry.older, entry.newer) = (None, Some(next_key));
                let world = self.after(|world| world.heads[key.head].stores(key.name, entry));
                next.push(("a stranger poses as the node", world));
            }
            if self.looks_for() == Some((key.head, key)) {
                // No Head ever makes a key with this number.
                let next_key = Key {
                    count: 0,
                    is_first: false,
                    ..key
                };
                let world = self.after(|world| world.node.next_key = Some(next_key));
                next.push(("a stranger poses as the Head", world));
            }
        }
        next
    }

    /// Everything that can happen next.
    fn next(&self, rules: Rules, most: Amount) -> Vec<Event> {
        let mut next = Vec::new();
        let is_short = most.tricks == 0;
        for head in HEADS {
            if self.so_far.tries < most.tries && !is_short {
                next.push(("the Head asks the node", self.asks(head, true)));
                next.push(("the Head asks another device", self.asks(head, false)));
            } else if self.so_far.tries < most.tries {
                let asks = self.asks(head, true);
                let answers = asks.answers(rules, head, Number(head, asks.heads[head].drawn));
                let hears = answers.and_then(|(line, world)| world.hears(rules, head, line));
                next.extend(hears.map(|mut world| {
                    // Nobody looks at these any more.
                    world
                        .lines
                        .retain(|line| matches!(line, Line::Admission(..)));
                    ("the Head asks, and the node answers", world)
                }));
            }
            for has_right_password in [false, true] {
                next.extend(self.agrees(rules, head, has_right_password));
            }
            if let Stage::Stores(name, entry, line) = self.heads[head].stage {
                let world = self.after(|world| {
                    world.heads[head].stage = Stage::Nothing;
                    world.heads[head].stores(name, entry);
                    world.lines.extend(line);
                });
                next.push(("the Head stores late", world));
            }
            if let Some((name, entry)) = self.heads[head].older {
                let world = self.after(|world| {
                    world.so_far.losses += 1;
                    let head = &mut world.heads[head];
                    (head.stage, head.older) = (Stage::Nothing, None);
                    head.entries.remove(&name);
                    head.entries.extend(entry.map(|entry| (name, entry)));
                });
                next.push((
                    "the power of the Head fails, and its last write is gone",
                    world,
                ));
            }
            if self.heads[head].stage != Stage::Nothing {
                let world = self.after(|world| {
                    world.so_far.losses += 1;
                    world.heads[head].stage = Stage::Nothing;
                });
                next.push(("the power of the Head fails", world));
            }
            for (name, entry) in &self.heads[head].entries {
                if *name != STRANGER && !entry.is_withdrawn {
                    next.push(("the owner withdraws it", self.is_withdrawn(head, *name)));
                }
            }
        }
        for line in &self.lines {
            match *line {
                Line::Question(head, number) => {
                    let answers = self.answers(rules, head, number);
                    next.extend(answers.map(|(_, world)| ("the node answers", world)));
                }
                Line::Answer(..) => {
                    let heard = HEADS.map(|head| self.hears(rules, head, *line));
                    next.extend(
                        heard
                            .into_iter()
                            .flatten()
                            .map(|it| ("the Head hears it", it)),
                    );
                }
                Line::Admission(settings, opener) => {
                    let taken = self.takes(rules, settings, opener);
                    if taken.is_some() && !rules.looks_at_the_stage_again {
                        let world = self.after(|world| {
                            world.forgets_its_fresh_key();
                            world.node.checks = Some(settings);
                        });
                        next.push(("the node begins to check an admission", world));
                    }
                    next.extend(taken.map(|world| ("the node takes an admission", world)));
                }
            }
        }
        let world = self.after(World::forgets_its_fresh_key);
        next.push(("an admission that it cannot open uses up its key", world));
        if self.so_far.tricks < most.tricks {
            let tricks = self.tricks(rules).into_iter().chain(self.poses());
            next.extend(tricks.map(|(what, mut world)| {
                world.so_far.tricks += 1;
                (what, world)
            }));
        }
        for head in HEADS {
            let name = self.node.name;
            if !rules.looks_at_the_head_last && self.entry(head, name).has_only_the_first_key() {
                let world = self.after(|world| world.has_looked = Some((head, name)));
                next.push(("the computer looks at the keys of the Head", world));
            }
        }

        let node = &self.node;
        if let (Some(settings), Doing::Nothing) = (node.checks, node.doing) {
            let world = self.begins_to_store(rules, settings);
            next.push(("the other checks are done", world));
        }
        for (what, written) in self.writes(rules, most) {
            // A write can be interrupted in the middle.
            if written.node.stored != node.stored {
                let unsure = self.reads(&written);
                for has_lost_power in [true, false] {
                    let started = unsure.starts_again(rules, has_lost_power).swap_remove(0);
                    next.push(("it starts again in the middle of a write", started.1));
                }
                next.extend(self.fails(rules, &written));
            }
            next.push((what, written));
        }
        if self.so_far.handshakes < most.handshakes {
            next.extend(
                self.message_3()
                    .map(|it| ("the Head accepts message 3", it)),
            );
        }
        next.extend(
            self.message_4()
                .map(|it| ("the node accepts message 4", it)),
        );
        if node.next_key.is_some() && !node.has_result {
            let world = self.after(|world| world.node.next_key = None);
            next.push(("message 4 is lost", world));
        }
        next.extend(
            self.first_message()
                .map(|it| ("the Head erases the older key", it)),
        );
        next.extend(self.starts_again(rules, true));
        next.extend(self.starts_again(rules, false));
        next.retain(|(_, world)| {
            let it = world.so_far;
            it.losses <= most.losses && it.restarts <= most.restarts && it.failures <= most.failures
        });
        next
    }

    // What has to be true

    fn finds_a_fault(&self, rules: Rules) -> Option<&'static str> {
        let (node, it) = (&self.node, &self.node.stored);
        if self.fault.is_some() {
            return self.fault;
        }
        if it.note.is_some() && it.pair.is_some_and(|name| name > self.last_wish) {
            return Some("reset: nobody has asked for it");
        }
        // A node that writes once more what it has stored last does nothing else before that is
        // done. And without a rule it goes by something else than its storage. What comes of these
        // two shows in the worlds after this one.
        if node.doing == Doing::WritesOnceMore || node.memory.is_some() {
            return None;
        }
        if node.doing == Doing::Nothing {
            let owner = it.settings.map(|settings| settings.key.name);
            if node.name <= self.last_reset || owner.is_some_and(|name| name <= self.last_reset) {
                return Some("reset: something is left in the storage");
            }
            if node.remembers {
                return Some("reset: something is left in the memory");
            }
            if it.is_damaged() {
                return Some("the node is damaged");
            }
            if let (Some(head), Some(settings)) = (it.realm, it.settings) {
                let entry = self.entry(head, node.name);
                if !entry.has(settings.key) && !entry.is_withdrawn {
                    return Some("apart: the Head does not have the key of the node");
                }
            }
        }
        for head in HEADS {
            let entry = self.entry(head, node.name);
            let has_joined = entry.newer.is_some() && entry.first_key().is_none();
            let is_here = it.realm == Some(head) && it.has_shaken_hands();
            if has_joined && !is_here && node.doing != Doing::Resets {
                return Some("apart: the Head believes that the node has joined");
            }
            let is_gone = |name: &Name| *name > self.last_wish && *name != node.name;
            if self.heads[head].entries.keys().any(is_gone) {
                return Some("the Head has admitted a node that is gone, and nobody has reset it");
            }
        }
        let is_known = |line: &Line| match line {
            Line::Admission(Settings { key, .. }, _) => {
                self.heads[key.head].entries.contains_key(&key.name)
            }
            _ => true,
        };
        if !self.lines.iter().all(is_known) {
            return Some("there is a credential that no registry knows");
        }
        for head in HEADS {
            let fault = self.is_told_something_wrong(rules, head);
            if fault.is_some() {
                return fault;
            }
        }
        for head in HEADS {
            if !self.comes_together_with(rules, head) {
                return Some("one more try does not help");
            }
            let mut reset = self.is_reset(rules);
            reset.comes_to_rest(rules);
            for (head, name) in reset.old_names() {
                reset = reset.is_withdrawn(head, name);
            }
            if !reset.comes_together_with(rules, head) {
                return Some("a reset and one more try do not help");
            }
        }
        None
    }

    /// What the computer at this Head tells the owner when the node says that it has joined.
    fn is_told_something_wrong(&self, rules: Rules, head: usize) -> Option<&'static str> {
        let (node, entry) = (&self.node, self.entry(head, self.node.name));
        if node.doing != Doing::Nothing || !node.has_joined(rules) {
            return None;
        }
        let is_at_home = node.stored.realm == Some(head);
        if !rules.notices_another_home {
            let waits_in_vain = entry.first_key().is_some() && !is_at_home;
            return waits_in_vain.then_some("told: it comes by itself, and it is somewhere else");
        }
        let has_looked = self.has_looked == Some((head, node.name));
        let is_sure = entry.has_only_the_first_key() || has_looked;
        (is_sure && is_at_home).then_some("told: it is somewhere else, and it is at home")
    }

    /// Nobody disturbs the node until it has nothing more to do.
    fn comes_to_rest(&mut self, rules: Rules) {
        loop {
            let reset = self.goes_on_with_the_reset(rules).pop();
            let Some(world) = self.stores(rules).or(reset.map(|(_, world)| world)) else {
                return;
            };
            *self = world;
        }
    }

    /// Whether one more try brings the node to this Head, with the right password, and if nobody
    /// disturbs it. A node that has joined needs none: it is there, or only a reset helps.
    fn comes_together_with(&self, rules: Rules, head: usize) -> bool {
        let mut world = self.clone();
        world.comes_to_rest(rules);
        let name = world.node.name;
        if world.node.has_joined(ALL_RULES) || world.entry(head, name).is_withdrawn {
            return true;
        }
        world.node.writes(|it| it.pair = Some(name));
        world.joins(rules, head).is_some_and(|world| {
            let (it, entry) = (world.node.stored, world.entry(head, world.node.name));
            let key = it.settings.map(|settings| settings.key);
            it.realm == Some(head) && entry.newer == key && entry.older.is_none()
        })
    }

    fn joins(&self, rules: Rules, head: usize) -> Option<World> {
        let asks = self.asks(head, true);
        let number = Number(head, asks.heads[head].drawn);
        let (answer, world) = asks.answers(rules, head, number)?;
        let shows = world.hears(rules, head, answer)?;
        let (_, mut world) = shows.agrees(rules, head, true).pop()?;
        if let Stage::Stores(name, entry, line) = world.heads[head].stage {
            world.heads[head].entries.insert(name, entry);
            world.lines.extend(line);
        }
        let right = Settings {
            key: world.entry(head, world.node.name).first_key()?,
            has_right_password: true,
        };
        let mut world = world.lines.iter().find_map(|line| match *line {
            Line::Admission(settings, opener) if settings == right => {
                world.takes(rules, settings, opener)
            }
            _ => None,
        })?;
        while let Some(stored) = world.stores(rules) {
            world = stored;
        }
        world.node.forgets_its_handshake();
        let accepted = world.message_3()?.message_4()?;
        accepted.stores(rules)?.stores(rules)?.first_message()
    }
}

/// What is kept of a world that was looked at. Two worlds with the same 128 bits would count as one,
/// and that does not happen.
fn fingerprint(world: &World) -> [u64; 2] {
    [0_u8, 1].map(|half| {
        let mut hasher = DefaultHasher::new();
        (half, world).hash(&mut hasher);
        hasher.finish()
    })
}

/// In which order the worlds have their turns.
enum Order {
    /// Those with the fewest events first. So the way to a fault is a short one.
    Near,
    /// Those that were found last first. That takes much less memory.
    Deep,
}

/// Goes through all worlds that can come out of each other. Returns how many there are, and how the
/// first fault has come about.
fn explore(
    rules: Rules,
    most: Amount,
    order: Order,
    mut look: impl FnMut(&World),
) -> (usize, Option<(&'static str, Vec<&'static str>)>) {
    let first = World::new();
    let mut known = HashSet::from([fingerprint(&first)]);
    let mut waiting = VecDeque::from([(0, first)]);
    // For each of them the place of the one before, and what has happened then.
    let mut ways = vec![(0, "")];
    while let Some((mut at, world)) = match order {
        Order::Near => waiting.pop_front(),
        Order::Deep => waiting.pop_back(),
    } {
        look(&world);
        if let Some(fault) = world.finds_a_fault(rules) {
            let mut path = Vec::new();
            while at > 0 {
                path.push(ways[at].1);
                at = ways[at].0;
            }
            path.reverse();
            return (ways.len(), Some((fault, path)));
        }
        for (what, world) in world.next(rules, most) {
            if known.insert(fingerprint(&world)) {
                waiting.push_back((ways.len(), world));
                ways.push((at, what));
            }
        }
    }
    (ways.len(), None)
}

/// So many, and by hand there can be more. With one more that takes 20 minutes and 2 GB of memory.
fn tries(number: u8) -> u8 {
    number + u8::try_from(setting("NONA_MORE_TRIES", 0)).unwrap()
}

/// Nothing goes wrong, however much of this happens. Returns how many worlds there are.
fn all_is_well(most: Amount, look: impl FnMut(&World)) -> usize {
    let (worlds, fault) = explore(ALL_RULES, most, Order::Deep, look);
    assert_eq!(fault, None, "{most:?}");
    println!("{most:?}: {worlds} worlds");
    worlds
}

const NOTHING: Amount = Amount {
    tries: 0,
    losses: 0,
    restarts: 0,
    failures: 0,
    handshakes: 0,
    resets: 0,
    tricks: 0,
};

#[test]
fn one_more_try_always_helps() {
    let most = Amount {
        tries: tries(2),
        losses: 1,
        restarts: 1,
        handshakes: 2,
        resets: 1,
        ..NOTHING
    };
    let (mut at_first, mut with_the_second, mut after_a_reset, mut elsewhere) = (0, 0, 0, 0);
    let worlds = all_is_well(most, |world| {
        let (it, name) = (&world.node.stored, world.node.name);
        if it.has_shaken_hands() {
            at_first += 1;
            with_the_second += usize::from(world.so_far.tries == 2);
            after_a_reset += usize::from(name > 1);
            let waits = |head| world.entry(head, name).has_only_the_first_key();
            elsewhere += usize::from(HEADS.into_iter().any(waits));
        }
    });
    // The node has joined in many of them, in each of these ways. In the last one another Head is
    // still waiting for it.
    assert!(worlds > 100_000);
    assert!(at_first > 30_000 && with_the_second > 30_000 && after_a_reset > 10_000);
    assert!(elsewhere > 5_000);
}

#[test]
fn a_storage_that_fails() {
    let two_tries = Amount {
        tries: tries(2),
        losses: 1,
        failures: 1,
        handshakes: 2,
        resets: 1,
        ..NOTHING
    };
    let one_try = Amount {
        tries: tries(1),
        restarts: 1,
        ..two_tries
    };
    assert!(all_is_well(two_tries, |_| ()) > 150_000);
    assert!(all_is_well(one_try, |_| ()) > 40_000);
}

#[test]
fn three_tries_and_two_losses_of_power() {
    let most = Amount {
        tries: tries(3),
        losses: 2,
        handshakes: 1,
        ..NOTHING
    };
    assert!(all_is_well(most, |_| ()) > 20_000);
}

#[test]
fn two_resets() {
    let two_tries = Amount {
        tries: tries(2),
        losses: 1,
        handshakes: 1,
        resets: 2,
        ..NOTHING
    };
    let one_try = Amount {
        tries: tries(1),
        ..two_tries
    };
    let and_a_restart = Amount {
        restarts: 1,
        ..one_try
    };
    let and_a_failure = Amount {
        failures: 1,
        ..one_try
    };
    assert!(all_is_well(two_tries, |_| ()) > 40_000);
    assert!(all_is_well(and_a_restart, |_| ()) > 15_000);
    assert!(all_is_well(and_a_failure, |_| ()) > 15_000);
}

const WITH_A_STRANGER: Amount = Amount {
    tries: 2,
    losses: 1,
    tricks: 2,
    ..NOTHING
};

#[test]
fn only_the_right_device_is_admitted() {
    let most = Amount {
        tries: tries(WITH_A_STRANGER.tries),
        ..WITH_A_STRANGER
    };
    assert!(all_is_well(most, |_| ()) > 300_000);
}

#[test]
fn a_stranger_and_all_the_rest() {
    let most = Amount {
        tries: tries(1),
        losses: 1,
        restarts: 1,
        failures: 1,
        handshakes: 1,
        resets: 1,
        tricks: 1,
    };
    assert!(all_is_well(most, |_| ()) > 500_000);
}

/// A rule that is left out, and what goes wrong then.
type Missing = (fn(&mut Rules), &'static str);

fn each_is_needed(missing: &[Missing], most: Amount) {
    for (leave_out, stated) in missing {
        let mut rules = ALL_RULES;
        leave_out(&mut rules);
        let (_, fault) = explore(rules, most, Order::Near, |_| ());
        let (fault, path) = fault.unwrap_or_else(|| panic!("nothing goes wrong: {rules:?}"));
        assert_eq!(fault, *stated, "{path:#?}");
    }
}

const NOT_SIGNED: &str = "admitted: a node that has not signed for this Head since it has asked";
const GONE: &str = "the Head has admitted a node that is gone, and nobody has reset it";
const UNKNOWN: &str = "there is a credential that no registry knows";
const APART: &str = "apart: the Head does not have the key of the node";
const NO_HELP: &str = "one more try does not help";
const IN_THE_STORAGE: &str = "reset: something is left in the storage";
const IN_THE_MEMORY: &str = "reset: something is left in the memory";
const TAKEN_FOR_IT: &str = "apart: the Head believes that the node has joined";

#[test]
fn every_rule_about_the_proof_is_needed() {
    let missing: [Missing; 6] = [
        (|it| it.draws_at_random = false, NOT_SIGNED),
        (|it| it.demands_a_proof = false, NOT_SIGNED),
        (|it| it.wants_the_open_number = false, NOT_SIGNED),
        (|it| it.names_the_head = false, NOT_SIGNED),
        (
            |it| it.names_the_offer = false,
            "admitted: with a descriptor that the node does not have",
        ),
        (
            |it| it.compares_the_digits = false,
            "admitted: another device than the one in the hand of the owner",
        ),
    ];
    each_is_needed(&missing, WITH_A_STRANGER);
}

#[test]
fn every_rule_about_the_seal_is_needed() {
    let missing: [Missing; 2] = [
        (|it| it.seals_the_admission = false, TAKEN_FOR_IT),
        (|it| it.names_the_fresh_key = false, TAKEN_FOR_IT),
    ];
    each_is_needed(&missing, WITH_A_STRANGER);
}

#[test]
fn every_rule_about_what_the_owner_hears_is_needed() {
    let missing: [Missing; 2] = [
        (
            |it| it.notices_another_home = false,
            "told: it comes by itself, and it is somewhere else",
        ),
        (
            |it| it.looks_at_the_head_last = false,
            "told: it is somewhere else, and it is at home",
        ),
    ];
    let most = Amount {
        tries: 2,
        handshakes: 1,
        ..NOTHING
    };
    each_is_needed(&missing, most);
}

#[test]
fn every_rule_about_the_keys_is_needed() {
    let missing: [Missing; 16] = [
        (|it| it.stores_its_pair_first = false, GONE),
        (|it| it.writes_it_once_more = false, GONE),
        (|it| it.stores_before_it_gives = false, UNKNOWN),
        (|it| it.stores_it_every_time = false, UNKNOWN),
        (|it| it.stores_in_one_step = false, APART),
        (|it| it.looks_at_the_stage_again = false, NO_HELP),
        (|it| it.forgets_the_handshakes = false, APART),
        (|it| it.goes_by_its_storage = false, APART),
        (|it| it.goes_by_the_next_key = false, NO_HELP),
        (|it| it.takes_another_one = false, NO_HELP),
        (|it| it.takes_none_after_that = false, NO_HELP),
        (|it| it.gives_the_same_key = false, APART),
        (|it| it.keeps_the_next_key = false, APART),
        (|it| it.reads_and_stores_at_once = false, APART),
        (|it| it.refuses_in_the_end = false, APART),
        (|it| it.refuses_not_sooner = false, NO_HELP),
    ];
    let most = Amount {
        tries: 2,
        losses: 1,
        restarts: 1,
        failures: 1,
        handshakes: 2,
        ..NOTHING
    };
    each_is_needed(&missing, most);
}

#[test]
fn every_rule_about_the_reset_is_needed() {
    let missing: [Missing; 8] = [
        (|it| it.goes_by_its_storage = false, IN_THE_STORAGE),
        (|it| it.notes_the_reset = false, IN_THE_MEMORY),
        (|it| it.starts_before_it_erases = false, IN_THE_STORAGE),
        (|it| it.starts_after_a_failed_note = false, IN_THE_STORAGE),
        (|it| it.erases_the_pair = false, IN_THE_STORAGE),
        (|it| it.clears_the_memory = false, IN_THE_MEMORY),
        (|it| it.knows_why_it_starts = false, IN_THE_MEMORY),
        (|it| it.notes_that_all_is_gone = false, IN_THE_MEMORY),
    ];
    let most = Amount {
        tries: 1,
        losses: 1,
        restarts: 1,
        failures: 1,
        resets: 1,
        ..NOTHING
    };
    each_is_needed(&missing, most);
}
