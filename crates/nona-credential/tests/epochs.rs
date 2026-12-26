// SPDX-License-Identifier: MIT OR Apache-2.0

//! The rules for withdrawing a Head (`spec/01-credentials.md`, sections 4.3, 5.2 and 6), in every
//! order of events of two small worlds. The crate itself keeps nothing between two calls, but
//! whoever uses it has to store the right things at the right time and to hand them on.
//!
//! - One reader among strangers. When it has once relied on a new epoch, it never takes the
//!   withdrawn Head again, wherever the power fails and however often it is started again.
//! - Two good Heads and a node. It is at home with one of them or with the withdrawn Head, and any
//!   of the three has signed its credential. One of the good Heads can break down for good, the
//!   node or the Heads may not find the other side any more, and a stranger can show everybody any
//!   credential. Whatever has happened, the node refuses the withdrawn Head in the end, and gets to
//!   its home Head, if that is a good one and works, and otherwise to another good one. It shares a
//!   key with each of them that nobody else knows. Only a node of the withdrawn Head that no good
//!   one can reach never hears of all this.
//!
//! The rules in question can be left out here one by one, which shows what they are for. Not in
//! here are the program of the owner, Clients, credentials that a node removes, handovers and what
//! the withdrawn Head writes into the registry, other keys for records, and how a node comes to a
//! key with a second Head. In the second world the epoch rises only once, the two Heads always find
//! each other, and a Head knows which Heads stay as soon as it has heard of the new epoch.

use std::collections::HashSet;
use std::collections::hash_map::{Entry, HashMap};
use std::hash::Hash;

use nona_credential::{Draft, DraftHolder, Id, Key, MAX_SIZE, Root, Signer, Trust};
use nona_crypto::{Signature, SigningKey};

/// The Heads. The first one is withdrawn: it gets nothing after epoch 1.
const WITHDRAWN: usize = 0;
const HOME: usize = 1;
const OTHER: usize = 2;

/// The highest epoch that there will be.
const HIGHEST: u32 = 3;

/// A credential is that of this Head, with this epoch.
type Shown = (usize, u32);

/// The credentials that there can be, and what the crate says to each of them.
struct Judge {
    root: Root<'static>,
    heads: HashMap<Shown, Vec<u8>>,
    /// Those of a node, one signed by each of the Heads.
    node: Vec<Vec<u8>>,
    known: HashMap<(Shown, bool, u32), bool>,
}

impl Judge {
    fn new() -> Self {
        let pair = |number: usize| {
            let mut public = [0; 65];
            let random = [number as u8; 32];
            let private = SigningKey::from_random(Signature::Esp256, &random, &mut public);
            let buffer = Box::leak(Box::new([0; Key::MAX_SIZE]));
            let key = Key::write(Signature::Esp256, &public, buffer).unwrap();
            (private.unwrap(), key)
        };
        let sign = |draft: Draft<'_>, key: &SigningKey| {
            let random = &[7; 32];
            let mut buffer = [0; MAX_SIZE];
            let signed = draft.sign(&[Signer { key, random }], &mut buffer);
            signed.unwrap().to_vec()
        };
        let (root_key, public) = pair(1);
        let root = Root::write(&[public], Box::leak(Box::new([0; 1024]))).unwrap();
        let mut heads = HashMap::new();
        for head in [WITHDRAWN, HOME, OTHER] {
            for epoch in 1..=if head == WITHDRAWN { 1 } else { HIGHEST } {
                let draft = Draft {
                    realm: root.realm(),
                    key: &pair(2 + head).1,
                    tags: &[],
                    holder: DraftHolder::Head {
                        epoch,
                        keys: &[pair(5 + head).1],
                    },
                };
                heads.insert((head, epoch), sign(draft, &root_key));
            }
        }
        let node = |head| {
            let draft = Draft {
                realm: root.realm(),
                key: &pair(8).1,
                tags: &[],
                holder: DraftHolder::Extension {
                    signer: pair(2 + head).1.id(),
                },
            };
            sign(draft, &pair(5 + head).0)
        };
        Judge {
            node: [WITHDRAWN, HOME, OTHER].map(node).to_vec(),
            root,
            heads,
            known: HashMap::new(),
        }
    }

    fn trust(&self, seen: u32) -> Trust<'_> {
        let nobody: &[Id] = &[];
        Trust {
            root: self.root.clone(),
            epoch: seen,
            withdrawn: nobody,
            time: None,
        }
    }

    /// Whether somebody who has seen this epoch accepts this credential of a Head.
    fn accepts(&mut self, head: Shown, seen: u32) -> bool {
        self.ask(head, false, seen)
    }

    /// Whether the same one accepts that of the node, with this credential of the Head that has
    /// signed it.
    fn accepts_node(&mut self, signer: Shown, seen: u32) -> bool {
        self.ask(signer, true, seen)
    }

    fn ask(&mut self, head: Shown, about_node: bool, seen: u32) -> bool {
        if let Some(known) = self.known.get(&(head, about_node, seen)) {
            return *known;
        }
        let (trust, encoded) = (self.trust(seen), &self.heads[&head]);
        let found = match about_node {
            true => trust.check_admitted(encoded, &self.node[head.0]),
            false => trust.check_head(encoded),
        };
        // Either way the caller learns which epoch has to be stored.
        let is_accepted = found.is_ok_and(|found| found.epoch() == head.1);
        self.known.insert((head, about_node, seen), is_accepted);
        is_accepted
    }
}

/// Every world that can come out of these, each with those that come next.
fn explore<W: Copy + Eq + Hash>(
    start: &[W],
    mut next: impl FnMut(&W) -> Vec<W>,
) -> HashMap<W, Vec<W>> {
    let mut worlds = HashMap::new();
    let mut open = start.to_vec();
    while let Some(world) = open.pop() {
        if let Entry::Vacant(place) = worlds.entry(world) {
            open.extend(place.insert(next(&world)).iter());
        }
    }
    worlds
}

// One reader among strangers

/// The places in its storage. That of a credential has the number of its Head, and in this one is
/// an epoch as a number by itself.
const NUMBER: usize = 3;

/// The Heads with which the reader shares a key. It stores their credentials. Of any other Head it
/// only stores the epoch.
const PARTNERS: [usize; 2] = [WITHDRAWN, HOME];

/// The rules of section 4.3 that can be left out here.
#[derive(Clone, Copy, Debug)]
struct Care {
    /// After a start it writes once more what it has read, before it relies on that.
    writes_again: bool,
    /// The number by itself counts, and not only the epochs in the credentials.
    counts_the_number: bool,
    /// It stores the credential of a partner if that is newer than the one before, and not only if
    /// it brings a new epoch. The reader can know the epoch already from another Head.
    stores_every_newer_one: bool,
}

const ALL_CARE: Care = Care {
    writes_again: true,
    counts_the_number: true,
    stores_every_newer_one: true,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Reader {
    /// The highest epoch for which the owner has signed.
    signed: u32,
    /// The epochs that it finds in its storage, and 0 for none.
    stored: [u32; 4],
    /// Those that are still there after a loss of power.
    safe: [u32; 4],
    /// Whether it has done everything that a start takes.
    is_ready: bool,
    /// What it has accepted, and does not rely on yet.
    taking: Option<Shown>,
    /// The highest epoch of each Head on which it has relied.
    relied_on: [u32; 3],
}

impl Reader {
    /// The highest epoch that it has seen. It knows that from its storage alone.
    fn highest(&self, care: Care) -> u32 {
        let places = if care.counts_the_number { 4 } else { 3 };
        self.stored[..places].iter().copied().max().unwrap()
    }

    /// Where it stores this. If there is nothing new, it stores nothing.
    fn place_for(&self, (head, epoch): Shown, care: Care) -> Option<usize> {
        let is_new = epoch > self.highest(care);
        let is_newer = epoch > self.stored[head];
        if PARTNERS.contains(&head) && is_newer && (is_new || care.stores_every_newer_one) {
            Some(head)
        } else {
            is_new.then_some(NUMBER)
        }
    }

    /// It is started again and finds this in its storage.
    fn started(&self, stored: [u32; 4], safe: [u32; 4], care: Care) -> Reader {
        let started = Reader {
            stored,
            safe,
            is_ready: false,
            taking: None,
            ..*self
        };
        match care.writes_again {
            true => started,
            false => started.ready(care),
        }
    }

    /// From now on it relies on what it has read.
    fn ready(mut self, care: Care) -> Reader {
        self.is_ready = true;
        for head in PARTNERS {
            if self.stored[head] == self.highest(care) {
                self.relied_on[head] = self.relied_on[head].max(self.stored[head]);
            }
        }
        self
    }

    fn next(&self, judge: &mut Judge, care: Care) -> Vec<Reader> {
        let mut next = Vec::new();
        // The owner raises the epoch.
        if self.signed < HIGHEST {
            let signed = self.signed + 1;
            next.push(Reader { signed, ..*self });
        }
        // The power fails.
        next.push(self.started(self.safe, self.safe, care));
        // It is started again, and the power stays on.
        next.push(self.started(self.stored, self.safe, care));
        if let Some((head, epoch)) = self.taking {
            let (mut stored, mut safe) = (self.stored, self.safe);
            if let Some(place) = self.place_for((head, epoch), care) {
                stored[place] = epoch;
                safe[place] = epoch;
            }
            // One of the two while it is storing this. It is there afterwards, although nobody
            // knew. Or it is there only as long as the power stays on.
            next.push(self.started(safe, safe, care));
            next.push(self.started(stored, safe, care));
            next.push(self.started(stored, self.safe, care));
            // It is stored, and only now does the reader rely on it.
            let mut done = Reader {
                stored,
                safe,
                taking: None,
                ..*self
            };
            done.relied_on[head] = done.relied_on[head].max(epoch);
            next.push(done);
        } else if !self.is_ready {
            // It writes one thing after the other once more.
            for place in 0..self.safe.len() {
                let mut written = *self;
                written.safe[place] = self.stored[place];
                next.push(written);
            }
            if self.safe == self.stored {
                next.push(self.ready(care));
            }
        } else {
            // Somebody shows it any credential that there is, however old.
            for shown in [(HOME, self.signed), (OTHER, self.signed), (WITHDRAWN, 1)] {
                for epoch in 1..=shown.1 {
                    if judge.accepts((shown.0, epoch), self.highest(care)) {
                        let taking = Some((shown.0, epoch));
                        next.push(Reader { taking, ..*self });
                    }
                }
            }
        }
        next
    }

    /// Whether it takes a credential of the withdrawn Head, although it has relied on a new epoch.
    fn falls_back(&self) -> bool {
        let is_new = |epoch: &u32| *epoch >= 2;
        self.relied_on.iter().any(is_new) && self.taking.is_some_and(|shown| shown.0 == WITHDRAWN)
    }

    /// Whether everything on which it has ever relied survives a loss of power.
    fn is_covered(&self) -> bool {
        self.safe.iter().max() >= self.relied_on.iter().max()
            && PARTNERS
                .iter()
                .all(|&head| self.safe[head] >= self.relied_on[head])
    }
}

/// Everything that can happen to a reader that begins with the credential of the withdrawn Head.
fn watch(judge: &mut Judge, care: Care) -> HashMap<Reader, Vec<Reader>> {
    let start = Reader {
        signed: 1,
        stored: [1, 0, 0, 0],
        safe: [1, 0, 0, 0],
        is_ready: true,
        taking: None,
        relied_on: [1, 0, 0],
    };
    explore(&[start], |reader| reader.next(judge, care))
}

/// From how many of these a reader gets to rely on the newest credential of this Head by itself:
/// the owner signs nothing more, and nothing is lost on the way.
fn let_in(worlds: &HashMap<Reader, Vec<Reader>>, head: usize) -> usize {
    let is_step = |from: &Reader, to: &Reader| {
        let mut places = from.stored.iter().zip(&to.stored);
        from.signed == to.signed && from.is_ready <= to.is_ready && places.all(|(a, b)| a <= b)
    };
    let mut good: HashSet<Reader> = worlds.keys().copied().collect();
    good.retain(|reader| reader.is_ready && reader.relied_on[head] == reader.signed);
    loop {
        let before = good.len();
        for (reader, next) in worlds {
            if next
                .iter()
                .any(|to| is_step(reader, to) && good.contains(to))
            {
                good.insert(*reader);
            }
        }
        if good.len() == before {
            return before;
        }
    }
}

#[test]
fn a_withdrawn_head_never_comes_back() {
    let mut judge = Judge::new();
    let worlds = watch(&mut judge, ALL_CARE);
    for reader in worlds.keys() {
        assert!(reader.is_covered() && !reader.falls_back(), "{reader:?}");
    }
    // A good Head gets in with its newest credential, whatever has happened.
    assert_eq!(
        [HOME, OTHER].map(|head| let_in(&worlds, head)),
        [worlds.len(); 2]
    );
    // The reader has come as far as that, by a credential and by the number alone.
    let highest = |head| worlds.keys().map(|reader| reader.relied_on[head]).max();
    assert_eq!([HOME, OTHER].map(highest), [Some(HIGHEST); 2]);

    // Whether everything is covered, and whether the reader falls back, if a rule is left out.
    let mut found = |leave_out: fn(&mut Care)| {
        let mut care = ALL_CARE;
        leave_out(&mut care);
        let worlds = watch(&mut judge, care);
        let is_covered = worlds.keys().all(Reader::is_covered);
        (is_covered, worlds.keys().any(Reader::falls_back))
    };
    assert_eq!(found(|_| ()), (true, false));
    assert_eq!(found(|care| care.writes_again = false), (false, true));
    assert_eq!(found(|care| care.counts_the_number = false), (false, true));
    // Without this one the withdrawn Head stays out. But after a loss of power a good one does,
    // too, because the reader has never stored the credential on which it had relied.
    let newer = found(|care| care.stores_every_newer_one = false);
    assert_eq!(newer, (false, false));
}

// Two good Heads and a node

/// The rows of the table in [`World`]. A Head has the same number as above.
const NODE: usize = 0;

/// The epoch that shuts out the withdrawn Head. The owner has signed for both good Heads.
const NEW: u32 = 2;

/// Who can reach the other side if the node and a Head have no session. One of them is enough to
/// begin one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Reach {
    Both,
    /// The Heads do not know where the node is, or it sleeps most of the time.
    OnlyTheNode,
    /// The Heads have moved, and the node does not know where they are.
    OnlyTheHeads,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct World {
    /// What everybody has stored: the epochs in the credentials of the three Heads.
    stored: [[u32; 3]; 3],
    /// The Head that has signed the credential of the node: a good one or the withdrawn one.
    signer: usize,
    /// The home Head of the node: a good one or the withdrawn one.
    home: usize,
    /// The good Head that has broken down for good, if one has.
    broken: Option<usize>,
    reach: Reach,
}

/// The nodes to which a Head shows its credential by itself and without a session.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum ShownTo {
    /// None. Every credential needs a session.
    Nobody,
    /// Those whose home Head was withdrawn or has broken down.
    Orphans,
    /// Also those whose home Head it is. This is the rule.
    ItsNodes,
    /// Also those that are at home with another good Head. This is one case too many.
    EveryNode,
}

/// The Heads that a node asks for their credential, without a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Asks {
    /// None. The node waits.
    Nobody,
    /// One that it needs, if it refuses the credential that it has of it. This is the rule.
    WhomItNeeds,
    /// Also those that it does not need. These are too many.
    Everybody,
}

/// The rules of section 5.2 that can be left out here.
#[derive(Clone, Copy, Debug)]
struct Rules {
    /// Every Head gets the new credentials of all Heads, and not only its own.
    everybody_gets_all: bool,
    /// A Head knows which Heads get a new credential, and takes only the others for withdrawn. One
    /// that is only missing can also be late.
    knows_who_stays: bool,
    shown_to: ShownTo,
    /// It shows a node its own credential, and no other one.
    only_its_own: bool,
    asks: Asks,
}

const ALL_RULES: Rules = Rules {
    everybody_gets_all: true,
    knows_who_stays: true,
    shown_to: ShownTo::ItsNodes,
    only_its_own: true,
    asks: Asks::WhomItNeeds,
};

impl World {
    fn highest(&self, who: usize) -> u32 {
        self.stored[who].into_iter().max().unwrap()
    }

    fn works(&self, who: usize) -> bool {
        self.broken != Some(who)
    }

    /// The good Head with which the node is at home, as long as that one works.
    fn good_home(&self) -> Option<usize> {
        (self.home != WITHDRAWN && self.works(self.home)).then_some(self.home)
    }

    /// Whether this one accepts that Head, with what it has stored of it.
    fn accepts(&self, judge: &mut Judge, who: usize, head: usize) -> bool {
        judge.accepts((head, self.stored[who][head]), self.highest(who))
    }

    /// Whether this Head accepts the credential of the node.
    fn accepts_the_node(&self, judge: &mut Judge, head: usize) -> bool {
        // If the Head has signed that credential itself, its own epoch counts (section 6).
        let signer = (self.signer, self.stored[head][self.signer]);
        let seen = match self.signer == head {
            true => signer.1,
            false => self.highest(head),
        };
        judge.accepts_node(signer, seen)
    }

    /// Whether the two can have a session. By section 6 each has to accept the credential of the
    /// other one. The keys for it are there, and nobody else knows them.
    fn can_speak(&self, judge: &mut Judge, one: usize, head: usize) -> bool {
        let is_accepted = match one {
            NODE => self.accepts_the_node(judge, head),
            _ => self.accepts(judge, head, one),
        };
        is_accepted && self.accepts(judge, one, head)
    }

    /// Somebody gets a credential and stores it, if it is good and new.
    fn receive(&self, judge: &mut Judge, who: usize, shown: Shown) -> Option<World> {
        let mut world = *self;
        world.stored[who][shown.0] = shown.1;
        let is_new = shown.1 > self.stored[who][shown.0];
        (self.works(who) && is_new && judge.accepts(shown, self.highest(who))).then_some(world)
    }

    /// By itself and without a session a Head shows its credential to this one only by this rule, or
    /// a wider one.
    fn least(&self, from: usize, to: usize, rules: Rules) -> ShownTo {
        // The Head for which there is no new credential was withdrawn. Or it is only late.
        let is_missing = self.highest(from) == NEW && self.stored[from][self.home] != NEW;
        let seems_withdrawn = is_missing && (self.home == WITHDRAWN || !rules.knows_who_stays);
        if to == NODE && self.home == from {
            ShownTo::ItsNodes
        } else if to == NODE && self.works(self.home) && !seems_withdrawn {
            ShownTo::EveryNode
        } else {
            ShownTo::Orphans
        }
    }

    /// Whether the node needs this Head. It has one home Head at a time (ADR-0005), and needs another
    /// one only if it refuses that one or gets no answer from it any more. It cannot know whether a
    /// Head is a good one.
    fn needs(&self, judge: &mut Judge, head: usize) -> bool {
        head == self.home || !self.works(self.home) || !self.accepts(judge, NODE, self.home)
    }

    /// Whether the node asks this Head for its credential.
    fn asks(&self, judge: &mut Judge, head: usize, rules: Rules) -> bool {
        match rules.asks {
            Asks::Nobody => false,
            Asks::WhomItNeeds => self.needs(judge, head) && !self.accepts(judge, NODE, head),
            Asks::Everybody => true,
        }
    }

    /// Everything that the owner, the Heads and the node can do next. Whatever gets lost on the way
    /// comes later, or never.
    fn next(&self, judge: &mut Judge, rules: Rules) -> Vec<World> {
        let mut next = Vec::new();
        // The owner brings each Head what it gets, one by one.
        for (who, of) in [(HOME, HOME), (OTHER, OTHER), (HOME, OTHER), (OTHER, HOME)] {
            if who == of || rules.everybody_gets_all {
                next.extend(self.receive(judge, who, (of, NEW)));
            }
        }
        // One of them signs anew for the node, if the withdrawn Head has signed for it.
        for head in [HOME, OTHER] {
            let can_sign = self.works(head) && self.accepts(judge, head, head);
            if self.signer == WITHDRAWN && can_sign {
                let signer = head;
                next.push(World { signer, ..*self });
            }
        }
        // The Heads show each other what they have, and the node their own.
        for (from, to) in [(HOME, OTHER), (OTHER, HOME), (HOME, NODE), (OTHER, NODE)] {
            let has_session =
                (to != NODE || self.needs(judge, from)) && self.can_speak(judge, to, from);
            let is_shown = rules.shown_to >= self.least(from, to, rules)
                && (to != NODE || self.reach != Reach::OnlyTheNode);
            let is_asked =
                to == NODE && self.reach != Reach::OnlyTheHeads && self.asks(judge, from, rules);
            if !self.works(from) || !(has_session || is_shown || is_asked) {
                continue;
            }
            for of in [HOME, OTHER] {
                if of == from || to != NODE || !rules.only_its_own {
                    next.extend(self.receive(judge, to, (of, self.stored[from][of])));
                }
            }
        }
        next
    }

    /// What nobody can prevent: one of the Heads breaks down, the node or the Heads do not find the
    /// other side any more, or a stranger shows somebody a credential.
    fn trouble(&self, judge: &mut Judge, with_stranger: bool) -> Vec<World> {
        let mut next = Vec::new();
        if self.reach == Reach::Both {
            let left = [Reach::OnlyTheNode, Reach::OnlyTheHeads];
            next.extend(left.map(|reach| World { reach, ..*self }));
        }
        for head in [HOME, OTHER] {
            let broken = Some(head);
            next.extend(self.broken.is_none().then_some(World { broken, ..*self }));
            for who in [NODE, HOME, OTHER].iter().filter(|_| with_stranger) {
                next.extend(self.receive(judge, *who, (head, NEW)));
            }
        }
        next
    }

    /// Nobody accepts the withdrawn Head, and the good ones can speak with each other. So can the
    /// node with its home Head, if that is a good one and works, and otherwise with every good one
    /// that does.
    fn is_good_end(&self, judge: &mut Judge) -> bool {
        // A node of the withdrawn Head that no good one can reach may never hear of all this
        // (section 7).
        let is_out = self.home == WITHDRAWN && self.reach == Reach::OnlyTheNode;
        [HOME, OTHER]
            .into_iter()
            .filter(|&head| self.works(head))
            .all(|head| !self.needs(judge, head) || self.can_speak(judge, NODE, head))
            && (self.broken.is_some() || self.can_speak(judge, HOME, OTHER))
            && [NODE, HOME, OTHER]
                .into_iter()
                .filter(|&who| self.works(who) && (who != NODE || !is_out))
                .all(|who| !self.accepts(judge, who, WITHDRAWN))
    }
}

/// What comes out under some rules.
#[derive(Debug)]
struct Outcome {
    worlds: usize,
    /// In so many of them nobody can do anything any more that leads to a good end.
    lost: usize,
    /// In so many of them the node refuses its good home Head, although that one works.
    parted: usize,
}

fn play(rules: Rules, with_stranger: bool) -> Outcome {
    let mut judge = Judge::new();
    let start = [WITHDRAWN, HOME, OTHER].map(|signer| {
        [HOME, WITHDRAWN].map(|home| World {
            stored: [[1; 3]; 3],
            signer,
            home,
            broken: None,
            reach: Reach::Both,
        })
    });
    let start = start.concat();
    let worlds = explore(&start, |world| {
        let mut next = world.next(&mut judge, rules);
        next.extend(world.trouble(&mut judge, with_stranger));
        next
    });
    for world in worlds.keys() {
        // Section 6: a Head goes on with a node whose credential it has signed, as long as the node
        // accepts it.
        let accepts = world.accepts(&mut judge, NODE, world.signer);
        assert!(!accepts || world.can_speak(&mut judge, NODE, world.signer));
        // Whoever has heard of the new epoch refuses the withdrawn Head, and a Head also every node
        // for which that one has signed, even if it is at home here.
        let turned = World {
            signer: WITHDRAWN,
            ..*world
        };
        for who in [NODE, HOME, OTHER] {
            if world.stored[who].contains(&NEW) {
                assert!(!world.accepts(&mut judge, who, WITHDRAWN));
                assert!(who == NODE || !turned.accepts_the_node(&mut judge, who));
            }
        }
    }
    let mut saved: HashSet<World> = worlds.keys().copied().collect();
    saved.retain(|world| world.is_good_end(&mut judge));
    loop {
        let before = saved.len();
        for world in worlds.keys() {
            // Trouble is no way out.
            let after = world.next(&mut judge, rules);
            if after.iter().any(|next| saved.contains(next)) {
                saved.insert(*world);
            }
        }
        if saved.len() == before {
            break;
        }
    }
    let is_parted = |world: &&World| {
        let home = world.good_home();
        home.is_some_and(|home| !world.accepts(&mut judge, NODE, home))
    };
    let parted = worlds.keys().filter(is_parted).count();
    let outcome = Outcome {
        worlds: worlds.len(),
        lost: worlds.len() - saved.len(),
        parted,
    };
    println!("{outcome:?} with {rules:?}, and a stranger: {with_stranger}");
    outcome
}

/// What comes out if a rule is left out.
fn play_without(leave_out: fn(&mut Rules), with_stranger: bool) -> Outcome {
    let mut rules = ALL_RULES;
    leave_out(&mut rules);
    play(rules, with_stranger)
}

/// All of these numbers but the last one are in ADR-0037, point 9.
#[test]
fn good_nodes_come_together_again() {
    let lost = |leave_out| {
        let outcome = play_without(leave_out, true);
        assert_eq!(outcome.worlds, 3_456);
        outcome.lost
    };
    assert_eq!(lost(|_| ()), 0);
    // If a credential needs a session, it cannot get to where there is none. For example, the node
    // is at home with the withdrawn Head. Or its home Head breaks down when the node has the new
    // credential of that one, and not yet that of the other Head.
    let under_a_session = |rules: &mut Rules| {
        rules.shown_to = ShownTo::Nobody;
        rules.asks = Asks::Nobody;
    };
    assert_eq!(lost(under_a_session), 1_296);
    // Or a stranger has shown the node that of the other Head. Then it refuses its home Head, which
    // works and gets its own a moment later. If that one has moved, the node cannot ask for it.
    assert_eq!(lost(|rules| rules.shown_to = ShownTo::Orphans), 96);
    // And if the Heads do not find the node, they cannot show it anything, so it has to ask.
    assert_eq!(lost(|rules| rules.asks = Asks::Nobody), 336);
    // If a Head gets only its own from the owner, one that breaks down takes with it all nodes for
    // which it has signed, until another one signs anew for them. That is not in here.
    assert_eq!(lost(|rules| rules.everybody_gets_all = false), 368);
}

/// A stranger can cut a node off from its home Head for a while, and nobody can prevent that. But
/// the Heads must not do it, as long as that one is good. So none of them shows its new credential
/// to a node that is at home with another good Head, or with one that it takes for withdrawn too
/// soon. And none shows a node the credential of another Head, because the node could get that
/// before the one of its home Head. For the same reason the node asks only a Head that it needs.
///
/// This is about what the node accepts. Its home Head can refuse it for a while, too: if it has its
/// own new credential, and not yet that of the Head which has signed for the node.
#[test]
fn no_good_head_cuts_a_node_off() {
    assert_eq!(play(ALL_RULES, false).parted, 0);
    let to_every_node = play_without(|rules| rules.shown_to = ShownTo::EveryNode, false);
    assert!(to_every_node.parted > 0);
    let too_soon = play_without(|rules| rules.knows_who_stays = false, false);
    assert!(too_soon.parted > 0);
    let those_of_others = play_without(|rules| rules.only_its_own = false, false);
    assert!(those_of_others.parted > 0);
    let asks_everybody = play_without(|rules| rules.asks = Asks::Everybody, false);
    assert!(asks_everybody.parted > 0);
}

/// A Head can hear of a new epoch before it gets its own new credential. For the nodes whose
/// credential it has signed itself, it takes the epoch in its own one for the highest. Otherwise
/// its whole site would stand still. It must not do so for any other node, not even if it has
/// admitted that node once: it would accept what the withdrawn Head has signed.
#[test]
fn a_head_goes_on_with_its_own_nodes() {
    let mut judge = Judge::new();
    let (own, seen) = (1, 2);
    assert!(!judge.accepts((OTHER, own), seen));
    assert!(!judge.accepts_node((OTHER, own), seen));
    assert!(judge.accepts_node((OTHER, own), own));
    assert!(judge.accepts_node((WITHDRAWN, 1), own));
    assert!(!judge.accepts_node((WITHDRAWN, 1), seen));
}
