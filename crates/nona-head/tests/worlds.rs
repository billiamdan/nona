// SPDX-License-Identifier: MIT OR Apache-2.0

//! The Head of `nonad` and the simulated node together, in a world of their own.
//!
//! The node is in C and has to be built first. That is why the tests are ignored unless they are
//! asked for:
//!
//! ```text
//! cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
//! cargo test --workspace -- --ignored
//! ```

mod world;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::slice::from_ref;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nona_coap::{Code, Datagram, Kind};
use nona_credential::{DraftHolder, Key};
use nona_local::talk::{Ask, Cause, Outcome, Owned, Reply, Standing, State, Want, Why};
use nona_testkit::{Random, setting};

use world::{
    BUTTON, DAMAGED, Disk, Left, MINUTE, NOT_ADMITTED, NOT_MINE, RELAY, SECOND, Side, TEMPERATURE,
    TOGGLE, Trouble, World, is_protected, is_request, public_key,
};

fn standing(world: &mut World) -> Option<Standing> {
    match world.ask(Ask::Node("lamp".into())).first() {
        Some(Reply::Node(view)) => Some(view.standing.clone()),
        _ => None,
    }
}

/// A Head with a realm, and a node that belongs to it and has just begun.
fn with_lamp(seed: u64) -> World {
    let mut world = World::new(seed);
    assert_eq!(world.join(), [Reply::Done]);
    assert!(world.admit("lamp"));
    world.start_node();
    world
}

/// What the Head says about the relay without asking the node, if it knows anything.
fn relay(world: &mut World) -> Option<State> {
    let answer = world.ask(Ask::Node("lamp".into()));
    let Some(Reply::Node(view)) = answer.first() else {
        return None;
    };
    let mut states = view.states.iter();
    states.find_map(|(number, state)| (*number == RELAY).then(|| state.clone()))
}

fn switched(on: bool) -> Want {
    Want::Write(RELAY, vec![Owned::Truth(on)])
}

/// Somebody begins to hear of every change of this.
fn follow(world: &mut World, number: u8) -> u64 {
    world.begin(Ask::Follow {
        node: "lamp".into(),
        number: Some(number),
    })
}

/// From now on every request to follow something gets lost.
fn lose_follows(world: &mut World) {
    world.loses = Some(Box::new(|to, datagram| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        to == Side::Node && read.code == Code::FETCH
    }));
}

/// Some people who want something all the time: each of them the next thing as soon as they have their
/// answer, or after half a minute without one.
struct Crowd {
    hash: [u8; 32],
    want: fn(usize) -> Want,
    /// Since when each of them waits, and over which connection.
    people: Vec<(u64, u64)>,
    /// How long it took until they had each of the answers.
    waited: Vec<u64>,
    /// How many of these say that it was refused, or that there was none in time.
    in_vain: usize,
}

impl Crowd {
    fn new(world: &mut World, firmware: u8, count: usize, want: fn(usize) -> Want) -> Self {
        let mut crowd = Crowd {
            hash: world.hash(firmware),
            want,
            people: Vec::new(),
            waited: Vec::new(),
            in_vain: 0,
        };
        for number in 0..count {
            let person = crowd.begins(world, number);
            crowd.people.push(person);
        }
        crowd
    }

    fn begins(&self, world: &mut World, number: usize) -> (u64, u64) {
        let wish = world.wish(self.hash, (self.want)(number));
        (world.now, world.begin(wish))
    }

    /// Lets time pass, and they go on.
    fn run(&mut self, world: &mut World, time: u64) {
        if self.people.is_empty() {
            return world.run(time);
        }
        for _ in 0..time {
            world.run(1);
            for place in 0..self.people.len() {
                let (since, client) = self.people[place];
                let heard = world.heard(client);
                let has_answer = heard.last().is_some_and(Reply::is_last);
                if has_answer {
                    self.waited.push(world.now - since);
                    self.in_vain += usize::from(!matches!(
                        heard[0],
                        Reply::Outcome(Outcome::Done(_)) | Reply::State(_, State::Values(..))
                    ));
                }
                if has_answer || world.now > since + 30 * SECOND {
                    self.people[place] = self.begins(world, self.waited.len());
                }
            }
        }
    }
}

/// How many sessions the two have had so far.
fn sessions(world: &World) -> usize {
    let is_session = |line: &&String| line.ends_with("a new session");
    world.log().iter().filter(is_session).count()
}

fn is_out(replies: &[Reply]) -> bool {
    replies == [Reply::Refused(Why::Withdrawn)]
}

/// Everything that the exit demo of Phase 0 shows, in a moment.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_demo() {
    let mut world = World::new(1);
    assert_eq!(world.join(), [Reply::Done]);
    assert!(!world.is_admitted());
    assert!(world.admit("lamp"));
    assert!(world.is_admitted());
    world.start_node();
    world.run(SECOND);

    // A simulated temperature, and a simulated relay.
    let answer = world.want(1, Want::Read(TEMPERATURE));
    let Some(Reply::State(TEMPERATURE, State::Values(values, 0))) = answer.first() else {
        panic!("{answer:?}");
    };
    let [Owned::Number(tenths)] = values[..] else {
        panic!("{values:?}");
    };
    assert!((205..=225).contains(&tenths));
    let toggled = world.want(1, Want::Invoke(TOGGLE, vec![]));
    let done = |on| Reply::Outcome(Outcome::Done(vec![Owned::Truth(on)]));
    assert_eq!(toggled, [done(true), Reply::Done]);
    let now = world.want(1, Want::Read(RELAY));
    let on = Reply::State(RELAY, State::Values(vec![Owned::Truth(true)], 0));
    assert_eq!(now, [on, Reply::Done]);

    // It cannot be admitted once more, or it would get the present key that the two share.
    let again = Ask::Admit {
        name: "lamp".into(),
        tags: vec![],
        key: world.node_key.clone(),
        descriptor: world.offer(1),
    };
    assert_eq!(world.ask(again), [Reply::Refused(Why::KnownNode)]);

    // One can follow what the node reports, and nothing else.
    let follow = |world: &mut World, number| {
        let node = "lamp".into();
        world.begin(Ask::Follow { node, number })
    };
    for (number, name) in [(TOGGLE, "method"), (BUTTON, "no-capability")] {
        let refused = follow(&mut world, Some(number));
        let why = Why::NotOffered(name.into());
        assert_eq!(world.heard(refused), [Reply::Refused(why)]);
    }
    let follower = follow(&mut world, None);
    assert_eq!(world.heard(follower).len(), 2);

    // Withdrawing the credential makes the next request fail, also after a restart of the Head.
    assert_eq!(world.ask(Ask::Withdraw("lamp".into())), [Reply::Done]);
    let last = world.heard(follower).pop();
    assert_eq!(last, Some(Reply::Refused(Why::Withdrawn)));
    let refused = follow(&mut world, None);
    assert!(is_out(&world.heard(refused)));
    assert!(is_out(&world.want(1, Want::Read(TEMPERATURE))));
    world.stop_head();
    world.run(10 * MINUTE);
    assert!(is_out(&world.want(1, Want::Read(TEMPERATURE))));
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn everybody_gets_an_answer_of_their_own() {
    let mut world = World::new(3);
    assert_eq!(world.join(), [Reply::Done]);
    assert!(world.admit("lamp"));
    // Nobody can wait for a node that is not there, and nothing has been sent.
    let asked = world.now;
    let nothing = |cause| Reply::Outcome(Outcome::Nothing(cause));
    let toggled = world.want(1, Want::Invoke(TOGGLE, vec![]));
    assert_eq!(toggled, [nothing(Cause::NotConnected), Reply::Done]);
    let read = world.want(1, Want::Read(RELAY));
    assert_eq!(
        read,
        [Reply::NoState(RELAY, Cause::NotConnected), Reply::Done]
    );
    // Nobody can have wanted something in the future. So this is good for no longer than the others.
    let (since, hash) = (world.now + MINUTE, world.hash(1));
    world.ask(Ask::Want {
        node: "lamp".into(),
        hash,
        since,
        want: Want::Read(RELAY),
    });
    assert_eq!(world.now - asked, 30 * SECOND);

    // Whoever waits when the session begins gets the answer at once.
    let client = world.begin(world.wish(hash, Want::Read(TEMPERATURE)));
    world.start_node();
    world.run(100);
    assert_eq!(world.heard(client).last(), Some(&Reply::Done));

    world.run(SECOND);
    // All at once: they get their turns, one after the other.
    let wants = [
        Want::Invoke(TOGGLE, vec![]),
        Want::Read(RELAY),
        Want::Write(RELAY, vec![Owned::Truth(false)]),
        Want::Read(RELAY),
    ];
    let clients = wants.map(|want| world.begin(world.wish(hash, want)));
    world.run(SECOND);
    let done = |values| Reply::Outcome(Outcome::Done(values));
    let is = |on| Reply::State(RELAY, State::Values(vec![Owned::Truth(on)], 0));
    let expected = [
        done(vec![Owned::Truth(true)]),
        is(true),
        done(vec![]),
        is(false),
    ];
    for (client, first) in clients.into_iter().zip(expected) {
        assert_eq!(world.heard(client), [first, Reply::Done]);
    }

    // The Head hears of something only now that somebody has wanted eleven seconds ago.
    let since = world.now - 11 * SECOND;
    let late = Ask::Want {
        node: "lamp".into(),
        hash,
        since,
        want: Want::Invoke(TOGGLE, vec![]),
    };
    assert_eq!(world.ask(late), [nothing(Cause::Late), Reply::Done]);

    // The node is gone, and the first one keeps the others waiting. It may have arrived.
    world.stop_node(1);
    world.lets_node_rest(MINUTE);
    let clients = [Want::Invoke(TOGGLE, vec![]), Want::Read(RELAY)]
        .map(|want| world.begin(world.wish(hash, want)));
    world.run(40 * SECOND);
    let unknown = Reply::Outcome(Outcome::Unknown(Cause::Silence));
    let not_known = |cause| Reply::NoState(RELAY, cause);
    let heard = world.heard(clients[0]);
    assert_eq!(heard, [unknown, not_known(Cause::Silence), Reply::Done]);
    let heard = world.heard(clients[1]);
    assert_eq!(heard, [not_known(Cause::Busy), Reply::Done]);

    // With the third firmware the command has to prove that it is new. It goes out again before
    // anything else.
    world.until(5 * MINUTE, "the node works", |it| it.works(1));
    gets_the_button(&mut world);
    let hash = world.hash(3);
    let clients = [Want::Invoke(TOGGLE, vec![]), Want::Read(RELAY)]
        .map(|want| world.begin(world.wish(hash, want)));
    world.run(SECOND);
    let heard = clients.map(|client| world.heard(client));
    let expected = [done(vec![Owned::Truth(true)]), is(true)];
    assert_eq!(heard, expected.map(|first| vec![first, Reply::Done]));
    // Without a proof the node has done nothing, so the Head knows what has come of it.
    world.stop_node(3);
    world.lets_node_rest(MINUTE);
    let toggled = world.want(3, Want::Invoke(TOGGLE, vec![]));
    assert_eq!(toggled, [nothing(Cause::Silence), Reply::Done]);
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_admits_nobody_twice() {
    let mut world = World::new(4);
    let key = |number| public_key(number).1;
    let offer = world.offer(1);
    let admit = |world: &mut World, name: &str, key: Vec<u8>, descriptor: &[u8]| {
        let answer = world.ask(Ask::Admit {
            name: name.into(),
            tags: vec![],
            key,
            descriptor: descriptor.into(),
        });
        match answer.into_iter().next() {
            Some(Reply::Admitted(admission)) => Ok(admission),
            Some(Reply::Refused(why)) => Err(why),
            other => panic!("{other:?}"),
        }
    };
    let refused = admit(&mut world, "lamp", key(1), &offer).unwrap_err();
    assert_eq!(refused, Why::NoRealm);
    // A credential of another Head, or with one key of another.
    let Some(Reply::Head(own)) = world.ask(Ask::Who).pop() else {
        panic!("the Head does not say who it is");
    };
    for (one, other) in [
        (key(1), key(2)),
        (key(1), own.record_key.clone()),
        (own.key.clone(), key(2)),
    ] {
        let refused = world.join_with(&one, &other);
        let why = Why::Credential("bad-key".into());
        assert_eq!(refused, [Reply::Refused(why)]);
    }
    assert_eq!(world.join(), [Reply::Done]);
    // The Head is no node that somebody could withdraw.
    let id = Key::read(&own.key).unwrap().id().to_string();
    let refused = world.ask(Ask::Withdraw(id));
    assert_eq!(refused, [Reply::Refused(Why::KnownKey)]);
    // The realm has one root.
    let other = world.join_other_realm();
    assert_eq!(other, [Reply::Refused(Why::HasRealm)]);

    // Its answer may have got lost, so it gets the same once more, until its first handshake.
    // Whoever waits for the node hears of that.
    let first = admit(&mut world, "lamp", key(1), &offer).unwrap();
    world.stop_head();
    world.run(5 * SECOND);
    let (node, hash) = ("lamp".to_owned(), world.hash(1));
    let follower = world.begin(Ask::Follow {
        node: node.clone(),
        number: None,
    });
    let want = Want::Read(RELAY);
    let reader = world.begin(world.wish(hash, want));
    let again = admit(&mut world, "lamp", key(1), &offer).unwrap();
    let ended = [Reply::Refused(Why::AdmittedAgain)];
    assert_eq!(world.heard(follower), ended);
    let over = [Reply::NoState(RELAY, Cause::Over), Reply::Done];
    assert_eq!(world.heard(reader), over);
    assert_eq!((again.key_name, &again.key), (first.key_name, &first.key));
    // That was for somebody else, and the node at the pipe does not take it.
    assert!(!world.is_admitted());
    assert_eq!(world.hands_over(&first), NOT_MINE);
    assert!(!world.is_admitted());
    // Another one gets another key.
    let refused = admit(&mut world, "lamp", key(2), &offer).unwrap_err();
    assert_eq!(refused, Why::NameTaken);
    let second = admit(&mut world, "heater", key(2), &offer).unwrap();
    assert!(second.key != first.key && second.key_name != first.key_name);
    // Nobody can be a node with the key of the root, or with one of the Head itself.
    for known in [key(world::ROOT), own.key.clone(), own.record_key.clone()] {
        let refused = admit(&mut world, "root", known, &offer).unwrap_err();
        assert_eq!(refused, Why::KnownKey);
    }
    let refused = admit(&mut world, "--yes", key(3), &offer).unwrap_err();
    assert_eq!(refused, Why::NoName);
    let refused = admit(&mut world, "fan", key(3), &offer[1..]).unwrap_err();
    assert!(matches!(refused, Why::Descriptor(_)));

    // A node that was withdrawn never comes back, but its name is free for another one.
    let withdraw = |world: &mut World| world.ask(Ask::Withdraw("lamp".into()));
    assert_eq!(withdraw(&mut world), [Reply::Done]);
    for is_new in [false, true] {
        if is_new {
            world.stop_head();
            world.run(5 * SECOND);
        }
        let refused = admit(&mut world, "bulb", key(1), &offer).unwrap_err();
        assert_eq!(refused, Why::Withdrawn);
    }
    world.forget_what_was_shown();
    admit(&mut world, "lamp", key(3), &offer).unwrap();
    assert_eq!(standing(&mut world), Some(Standing::InUse));
    assert_eq!(withdraw(&mut world), [Reply::Done]);
}

/// A node looks at what it gets when it is admitted. It is an Extension and nothing else, whoever
/// says otherwise.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_joins_only_as_what_it_is() {
    let mut world = World::new(28);
    let as_client = |signer| DraftHolder::Client {
        signer,
        until: 1 << 40,
    };
    assert!(world.admits_by_hand(as_client) > 0);
    assert!(!world.is_admitted());
    let as_extension = |signer| DraftHolder::Extension { signer };
    assert_eq!(world.admits_by_hand(as_extension), 0);
    assert!(world.is_admitted());
}

/// Somebody sends the Head this forged message again and again, each time with another ciphertext.
fn uses_up_half_of_the_key(world: &mut World, mut forged: Vec<u8>) {
    for number in 0..8_300_u32 {
        let at = forged.len() - 4;
        forged[at..].copy_from_slice(&number.to_be_bytes());
        world.somebody_sends_to_head(&forged);
    }
}

/// Somebody sends the Head one forged message after the other. Each of them uses up a little of the
/// key that the two have. When half of it is gone, the Head asks the node for another one.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_two_agree_on_another_key_in_time() {
    let mut world = with_lamp(5);
    // The node made a handshake only now, and waits for up to a minute and a half until the next.
    world.run(10 * SECOND);
    assert_eq!(sessions(&world), 1);
    let forged = world.forged();
    uses_up_half_of_the_key(&mut world, forged);
    assert_eq!(sessions(&world), 1);
    let before = world.taken.len();
    let follower = follow(&mut world, RELAY);
    for _ in 0..3 * MINUTE {
        if sessions(&world) == 1 {
            world.run(1);
        }
    }
    assert_eq!(sessions(&world), 2);
    // Whoever follows something hears why the Head does not know it for a moment.
    let last = world.heard(follower).pop();
    assert_eq!(last, Some(Reply::NoState(RELAY, Cause::NewSession)));
    // Nothing under the new session arrives at the Head. So it does not know whether the node has
    // it, and only calls.
    let begun = world.taken.len();
    world.loses = Some(Box::new(|to, datagram| {
        to == Side::Head && is_protected(datagram)
    }));
    world.run(3 * MINUTE);
    let asks = |(to, datagram): &(Side, Vec<u8>)| *to == Side::Node && is_request(datagram);
    assert!(!world.taken[begun..].iter().any(asks));
    world.loses = None;
    world.until(3 * MINUTE, "the node works", |it| it.works(1));
    // The Head has asked for it once or twice, and the node reports a temperature every two
    // seconds.
    let count = begun - before;
    assert!(count < 300, "{count} datagrams");
}

/// In a new session nobody follows anything at first, and the node knows that. So whatever changes
/// then, the Head reads the descriptor and begins its two follows only once.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_new_session_costs_one_beginning() {
    let mut world = with_lamp(23);
    world.trouble.way = 700;
    for _ in 0..10 {
        world.run(2 * MINUTE);
        let before = sessions(&world);
        world.stop_head();
        while sessions(&world) == before {
            world.run(100);
        }
        let begun = world.taken.len();
        world.run(40 * SECOND);
        let asks = |(to, datagram): &&(Side, Vec<u8>)| *to == Side::Node && is_request(datagram);
        let asked: BTreeSet<_> = world.taken[begun..].iter().filter(asks).collect();
        assert_eq!(asked.len(), 3);
    }
}

/// While a node is away, the Head only calls. It does not go on asking for what it wants to follow.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_only_calls_a_node_that_is_away() {
    let mut world = with_lamp(6);
    world.run(5 * MINUTE);
    world.stop_node(1);
    world.lets_node_rest(60 * MINUTE);
    let before = world.taken.len();
    world.run(60 * MINUTE);
    let to_node = world.taken[before..]
        .iter()
        .filter(|(to, _)| *to == Side::Node);
    let said: Vec<&[u8]> = to_node.map(|(_, datagram)| &datagram[..]).collect();
    let requests: BTreeSet<_> = said.iter().filter(|it| is_request(it)).collect();
    let calls = said.iter().filter(|it| !is_protected(it)).count();
    // One request that got no answer, the same byte for byte every time.
    assert_eq!(requests.len(), 1);
    // After 0, 10, 30, 70, 150, 310, 630, 1270, 2230 and 3190 seconds, from the first doubt on.
    assert!((9..=11).contains(&calls), "{calls} calls");
    world.until(MINUTE, "the node works again", |it| it.works(1));
}

/// A node is off, and somebody asks it something again and again. Whoever looks at it sees that it
/// did not answer the last time.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_that_is_off_looks_like_that() {
    let is_silent = |world: &mut World| {
        let Reply::Node(view) = &world.ask(Ask::Node("lamp".into()))[0] else {
            panic!("the node is there");
        };
        view.is_silent
    };
    let mut world = with_lamp(31);
    world.run(MINUTE);
    assert!(!is_silent(&mut world));
    world.stop_node(1);
    world.lets_node_rest(MINUTE);
    for _ in 0..3 {
        assert!(!world.works(1) && is_silent(&mut world));
        world.run(SECOND);
    }
    world.until(2 * MINUTE, "the node works again", |it| it.works(1));
    assert!(!is_silent(&mut world));
}

/// A request of the Head to follow the relay gets lost, and every copy of it. The rest arrives, so
/// nothing else is wrong. The Head has to try it once more.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn what_the_head_wants_to_follow_it_asks_for_again() {
    let mut world = World::new(7);
    assert_eq!(world.join(), [Reply::Done]);
    assert!(world.admit("lamp"));
    let lost = Rc::new(RefCell::new(Vec::new()));
    let seen = lost.clone();
    world.loses = Some(Box::new(move |to, datagram| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        // The first is for the temperature, and the second for the relay.
        if to == Side::Node && read.code == Code::FETCH {
            let mut seen = seen.borrow_mut();
            if !seen.contains(&read.token) {
                seen.push(read.token);
            }
            return seen.get(1) == Some(&read.token);
        }
        false
    }));
    world.start_node();
    world.run(MINUTE);
    let follower = follow(&mut world, RELAY);
    let knows = |world: &World| {
        world
            .heard(follower)
            .iter()
            .any(|it| matches!(it, Reply::State(..)))
    };
    assert!(lost.borrow().len() == 2 && !knows(&world));
    // It gives up after a minute and a half at most, and hears of the temperature right after that.
    world.run(MINUTE);
    assert!(knows(&world), "the Head does not try again");

    // The next time every request for a follow is lost. Then the Head does not go on saying what it
    // has heard before.
    lose_follows(&mut world);
    world.stop_node(1);
    world.run(2 * MINUTE);
    let Reply::Node(view) = &world.ask(Ask::Node("lamp".into()))[0] else {
        panic!("the node is there");
    };
    assert_eq!(view.states, []);
    let last = world.heard(follower).pop();
    assert_eq!(last, Some(Reply::NoState(RELAY, Cause::Silence)));
}

/// A message of a session that nobody has comes from the address of the node. So the node may have
/// another session than the Head, and until that is clear the Head only calls.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_head_that_doubts_only_calls() {
    let mut world = with_lamp(19);
    world.run(SECOND);
    // Its reports end their follows now, and the Head asks for them again a minute later.
    world.lets_node_lie(u32::MAX);
    world.run(30 * SECOND);
    // But before that nothing arrives from the node any more.
    world.loses = Some(Box::new(|to, _| to == Side::Head));
    world.somebody_sends_another_session();
    let before = world.taken.len();
    world.run(5 * MINUTE);
    let to_node = world.taken[before..].iter();
    let is_request = |(to, datagram): &&(Side, Vec<u8>)| *to == Side::Node && is_request(datagram);
    assert_eq!(to_node.filter(is_request).count(), 0);
    world.loses = None;
    world.until(5 * MINUTE, "the node works", |it| it.works(1));
}

/// A node says of a report that it holds for years. Then it is gone. The Head must not believe the
/// report for longer than the descriptor allows.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn no_report_holds_for_longer_than_the_descriptor_says() {
    let mut world = with_lamp(20);
    world.run(SECOND);
    let follower = follow(&mut world, TEMPERATURE);
    world.lets_node_lie(u32::MAX);
    world.run(3 * MINUTE);
    assert!(matches!(
        world.heard(follower).last(),
        Some(Reply::State(..))
    ));
    let line = "lamp: it has a fault: a report of temperature (1) holds for too long";
    assert!(world.log().iter().any(|it| it == line));
    world.stop_node(1);
    world.lets_node_rest(60 * MINUTE);
    world.run(3 * MINUTE);
    let last = world.heard(follower).pop();
    assert_eq!(last, Some(Reply::NoState(TEMPERATURE, Cause::Silence)));
}

/// A node forgets who follows it when it is started again, and somebody can end a follow with a
/// forged message. In both cases the node asks its Head something, and that begins anew.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_follow_that_was_lost_is_back_after_ten_seconds() {
    let mut world = with_lamp(12);
    world.trouble.way = 100;
    world.run(MINUTE);
    let follower = follow(&mut world, TEMPERATURE);
    for is_forged in [true, false] {
        if is_forged {
            // Somebody is faster than the acknowledgement of the Head. With the next report the node
            // notices that.
            while !world.somebody_resets_a_report() {
                world.run(1);
            }
            world.run(8 * SECOND);
        } else {
            world.stop_node(1);
            world.run(3 * SECOND);
        }
        world.run(11 * SECOND);
        let before = world.heard(follower).len();
        world.run(10 * SECOND);
        let count = world.heard(follower).len() - before;
        assert!(count > 0, "nobody hears of the temperature any more");
        world.run(MINUTE);
    }
}

/// The node has asked something after its start, and the answers of the Head get lost. Then
/// somebody ends a follow with a forged message. The answer that comes at last is older than that,
/// so the node has to ask once more.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn only_an_answer_to_a_later_question_counts() {
    let mut world = with_lamp(25);
    world.trouble.way = 100;
    world.run(MINUTE);
    let follower = follow(&mut world, TEMPERATURE);
    world.loses = Some(Box::new(|to, datagram| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        to == Side::Node && !read.code.is_request() && is_protected(datagram)
    }));
    world.stop_node(1);
    // The Head has heard the question all the same, and follows everything again.
    world.run(5 * SECOND);
    while !world.somebody_resets_a_report() {
        world.run(1);
    }
    // With the next report the node notices that nobody follows any more.
    world.run(8 * SECOND);
    world.loses = None;
    // The next copy of the question comes within 30 seconds, and the Head begins ten seconds later.
    world.run(42 * SECOND);
    let before = world.heard(follower).len();
    world.run(10 * SECOND);
    let count = world.heard(follower).len() - before;
    assert!(count > 0, "nobody hears of the temperature any more");
}

/// The Head is away for an hour. The node asks whether it is there, and once more after the first
/// handshake that comes to nothing. After that it only tries to make a new session.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_does_not_go_on_asking_a_head_that_is_away() {
    let mut world = with_lamp(26);
    world.run(5 * MINUTE);
    world.stop_head();
    world.lets_head_rest(60 * MINUTE);
    let before = world.taken.len();
    world.run(60 * MINUTE);
    let taken = world.taken[before..].iter();
    let questions: BTreeSet<_> = taken
        .filter(|(to, datagram)| *to == Side::Head && is_request(datagram))
        .collect();
    assert_eq!(questions.len(), 2);
    world.until(3 * MINUTE, "the node works again", |it| it.works(1));
}

/// The button is pressed twice in a row, and the second report has to wait until the first one has
/// arrived. Before that somebody ends the follow with a forged message.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn what_waits_for_its_turn_is_not_forgotten() {
    let mut world = with_lamp(16);
    world.run(SECOND);
    gets_the_button(&mut world);
    world.run(MINUTE);
    let follower = follow(&mut world, BUTTON);
    world.trouble.way = 400;
    // The temperature has just changed, and reports nothing now.
    world.run(2 * SECOND - world.now % (2 * SECOND) + 900);
    world.press();
    world.run(110);
    world.press();
    assert!(world.somebody_resets_a_report());
    world.run(15 * SECOND);
    let last = world.heard(follower).pop();
    let is_there = matches!(
        last,
        Some(Reply::State(BUTTON, State::Event { count: 2, .. }))
    );
    assert!(is_there, "{last:?}");
}

/// The node comes back with other firmware, and what it asks its Head then gets lost. The Head
/// finds out all the same, as soon as the node refuses a request that was made for the old
/// descriptor.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_refusal_shows_that_a_node_has_other_firmware() {
    let mut world = with_lamp(13);
    world.run(MINUTE);
    world.loses = Some(Box::new(|to, datagram| {
        to == Side::Head && is_request(datagram)
    }));
    world.keeps_port = true;
    world.stop_node(2);
    world.run(3 * SECOND);
    assert!(!world.works(1));
    world.until(11 * SECOND, "the node works", |it| it.works(2));
}

/// A node can come back with a descriptor that this Head cannot use. Then there is nothing to
/// approve, and the owner hears why. When it has the firmware from before, everything is in order
/// again.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_owner_hears_why_a_node_cannot_be_used() {
    let mut world = with_lamp(29);
    world.run(MINUTE);
    let unusable = Some(Standing::Unusable("version".into()));
    world.shows_version = 1;
    world.stop_node(1);
    world.run(15 * SECOND);
    assert_eq!(standing(&mut world), unusable);
    // The Head remembers that.
    world.stop_head();
    world.run(5 * SECOND);
    assert_eq!(standing(&mut world), unusable);
    let refused = [Reply::Refused(Why::Descriptor("version".into()))];
    assert_eq!(world.want(1, Want::Read(TEMPERATURE)), refused);
    let (node, hash) = ("lamp".into(), world.hash(1));
    let approved = world.ask(Ask::Approve { node, hash });
    assert_eq!(approved, [Reply::Refused(Why::NothingWaits)]);
    world.shows_version = 0;
    world.stop_node(1);
    world.until(2 * MINUTE, "the node works again", |it| it.works(1));
    assert_eq!(standing(&mut world), Some(Standing::InUse));
}

/// A person does not wait until the Head has asked for everything that it wants to know itself.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_person_goes_first() {
    for way in [SECOND, 1_500] {
        let mut world = with_lamp(8);
        world.trouble.way = way;
        world.until(MINUTE, "the two have a session", |it| {
            it.log()
                .last()
                .is_some_and(|line| line.ends_with("a new session"))
        });
        // Now the node asks something, which takes one way there and one back. Then the Head reads the
        // descriptor and begins two follows, and each of these takes as long. The answer about the
        // descriptor is on its way.
        world.run(2 * way + 500);
        let asked = world.now;
        assert!(world.works(1));
        let took = world.now - asked;
        assert!(took <= 4 * way, "{took} ms");
        // That does not cut off the beginning. So besides the answer for this person the Head has
        // asked for the descriptor and for two follows, and for each of them once.
        world.run(MINUTE);
        let taken = world.taken.iter();
        let asked = taken.filter(|(to, datagram)| *to == Side::Node && is_request(datagram));
        assert_eq!(asked.collect::<BTreeSet<_>>().len(), 4);
    }
}

/// Somebody gives a command and looks at the node right after that. The Head does not say then how
/// things were before. It asks, and so it knows a moment later how they are, also if the command has
/// changed nothing and the node has nothing to report.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_sees_how_it_was_before_a_command() {
    let mut world = with_lamp(38);
    world.run(10 * SECOND);
    let is = |on, age| State::Values(vec![Owned::Truth(on)], age);
    assert!(
        matches!(relay(&mut world), Some(State::Values(values, _)) if values == [Owned::Truth(false)])
    );
    let hash = world.hash(1);
    for on in [true, true, false, false, true] {
        let client = world.begin(world.wish(hash, switched(on)));
        assert_eq!(relay(&mut world), Some(State::OutOfDate));
        // One millisecond there, and one back.
        world.run(2);
        let done = Reply::Outcome(Outcome::Done(vec![]));
        assert_eq!(world.heard(client), [done, Reply::Done]);
        assert_eq!(relay(&mut world), Some(State::OutOfDate));
        let follower = follow(&mut world, RELAY);
        world.run(2);
        assert_eq!(relay(&mut world), Some(is(on, 0)));
        let heard = [State::OutOfDate, is(on, 0)].map(|state| Reply::State(RELAY, state));
        assert_eq!(world.heard(follower), heard);
        // A question changes nothing.
        world.begin(world.wish(hash, Want::Read(RELAY)));
        assert_eq!(relay(&mut world), Some(is(on, 0)));
        world.run(20);
    }
    // Of a node that is thrown out there is nothing more to say.
    world.begin(world.wish(hash, switched(false)));
    assert_eq!(world.ask(Ask::Withdraw("lamp".into())), [Reply::Done]);
    assert_eq!(relay(&mut world), None);
}

/// The node says how the relay is, and somebody holds that back while the relay is switched. When it
/// arrives, the Head does not take it for news. The last time the command does not get through for a
/// while, so everybody knows already that nobody knows.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_report_from_before_a_command_is_no_news() {
    for late in (0..8).chain([2_500]) {
        let is_slow = late > SECOND;
        let mut world = with_lamp(39);
        world.run(SECOND);
        // The relay is the last thing that the Head has asked to follow.
        let token = |datagram: &[u8]| Datagram::read(datagram).expect("it can be read").token;
        let is_follow = |datagram: &[u8]| {
            Datagram::read(datagram).is_ok_and(|datagram| datagram.code == Code::FETCH)
        };
        let mut taken = world.taken.iter();
        let last = taken.rfind(|(_, datagram)| is_follow(datagram));
        let of_relay = token(&last.expect("there is one").1);
        let held = Rc::new(RefCell::new(None));
        let is_cut = Rc::new(Cell::new(false));
        let (holds, cuts) = (held.clone(), is_cut.clone());
        world.loses = Some(Box::new(move |to, datagram| {
            let is_report = to == Side::Head && token(datagram) == of_relay;
            if is_report {
                *holds.borrow_mut() = Some(datagram.to_vec());
            }
            is_report || (to == Side::Node && cuts.get())
        }));
        // After a minute it is due in any case.
        world.run(MINUTE);
        let report = held.borrow().clone().expect("the node has said it");

        let follower = follow(&mut world, RELAY);
        let hash = world.hash(1);
        is_cut.set(is_slow);
        world.begin(world.wish(hash, switched(true)));
        // Somebody else wants something, so the question of the Head has to wait.
        world.begin(world.wish(hash, Want::Read(TEMPERATURE)));
        for time in 0..if is_slow { 9_500 } else { 50 } {
            if time == late {
                world.somebody_sends_to_head(&report);
                is_cut.set(false);
            }
            let old = [Owned::Truth(false)];
            let is_old =
                matches!(relay(&mut world), Some(State::Values(values, _)) if values == old);
            assert!(!is_old, "after {time} ms, and {late}");
            world.run(1);
        }
        let on = vec![Owned::Truth(true)];
        assert!(matches!(relay(&mut world), Some(State::Values(values, _)) if values == on));
        // The first is from before the command.
        let heard = &world.heard(follower)[1..];
        let now = State::Values(on, 0);
        let expected = is_slow.then_some(State::OutOfDate).into_iter().chain([now]);
        let expected: Vec<_> = expected.map(|state| Reply::State(RELAY, state)).collect();
        assert_eq!(heard, expected);
    }
}

/// Whatever comes of a command, the Head asks at once how things are.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_asks_after_every_command() {
    let is_known = |world: &mut World| matches!(relay(world), Some(State::Values(..)));
    // The node refuses it, because it has other firmware by now.
    let mut world = with_lamp(41);
    world.run(5 * SECOND);
    assert!(is_known(&mut world));
    world.stop_node(2);
    world.run(3 * SECOND);
    let refused = world.want(1, switched(true));
    assert!(matches!(
        refused[..],
        [Reply::Outcome(Outcome::Nothing(_)), Reply::Done]
    ));
    assert!(!is_known(&mut world));
    // So it refuses the question as well, and the Head begins anew.
    let is_question = |(to, datagram): &(Side, Vec<u8>)| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        *to == Side::Node && read.code == Code::FETCH
    };
    assert!(is_question(world.taken.last().expect("there is one")));
    world.until(10 * SECOND, "the Head knows it again", is_known);

    // Nothing gets through for ten seconds.
    let mut world = with_lamp(47);
    world.run(10 * SECOND);
    world.loses = Some(Box::new(|to, _| to == Side::Node));
    let hash = world.hash(1);
    let client = world.begin(world.wish(hash, switched(true)));
    world.run(10 * SECOND - 1);
    world.loses = None;
    world.run(SECOND);
    let unknown = Reply::Outcome(Outcome::Unknown(Cause::Silence));
    assert_eq!(world.heard(client).first(), Some(&unknown));
    assert!(is_known(&mut world));
}

/// The Head asks something after every command. If that gets lost, the next command does not have to
/// wait until it goes out again. The Head comes back to it by itself, and does not begin anew for that.
/// These commands change nothing, so the node has nothing to say.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn what_the_head_asks_after_a_command_holds_nobody_up() {
    let mut world = with_lamp(40);
    world.run(30 * SECOND);
    let follower = follow(&mut world, RELAY);
    // Every question gets lost. So the next command waits for two seconds, the one after that for
    // four, then for eight, and then for nine and a half. Even that leaves enough time for it.
    let commands = |world: &mut World, count| {
        lose_follows(world);
        let asked = world.now;
        for _ in 0..count {
            let done = Reply::Outcome(Outcome::Done(vec![]));
            assert_eq!(world.want(1, switched(false)), [done, Reply::Done]);
        }
        world.loses = None;
        (world.now - asked) / SECOND
    };
    assert_eq!(commands(&mut world, 6), 2 + 4 + 8 + 2 * 9 + 1);
    let before = world.taken.len();
    world.run(4 * SECOND);
    let off = State::Values(vec![Owned::Truth(false)], 0);
    let heard = &world.heard(follower)[1..];
    // Until then nobody could say how it is, and that was said once.
    let expected = [State::OutOfDate, off].map(|state| Reply::State(RELAY, state));
    assert_eq!(heard, expected);
    let taken = world.taken[before..].iter();
    let asked = taken.filter(|(to, datagram)| *to == Side::Node && is_request(datagram));
    assert_eq!(asked.count(), 1);
    // It is patient for a little longer than the last answer took, which came after two seconds.
    let took = commands(&mut world, 2);
    assert!((2..=3).contains(&took), "{took} s");
}

/// The node acknowledges a question, but does not answer yet. It does that if it wants a challenge and
/// has given another one just before. Then the Head has to wait for 15 seconds, or it could miss the
/// challenge every time (`spec/02-session.md`, section 1.5). Here somebody else says that in its name.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_waits_for_what_the_node_has_promised() {
    let mut world = with_lamp(45);
    world.run(20 * SECOND);
    lose_follows(&mut world);
    world.want(1, switched(false));
    let question = &world.taken.last().expect("it has gone out").1;
    let id = Datagram::read(question).expect("it can be read").id;
    world.run(SECOND);
    world.somebody_sends_to_head(&Datagram::empty(Kind::Acknowledgement, id));
    // Nobody wants it any more after ten seconds.
    let busy = Reply::NoState(TEMPERATURE, Cause::Busy);
    assert_eq!(world.want(1, Want::Read(TEMPERATURE)), [busy, Reply::Done]);
    world.run(3 * SECOND);
    let asked = world.now;
    assert!(world.works(1));
    let waited = world.now - asked;
    assert!((2 * SECOND..3 * SECOND).contains(&waited), "{waited} ms");
}

/// Somebody follows the relay, and it is switched right after the node has gone off. They do not go on
/// believing the last thing that they have heard. Whoever comes later hears the same, and all of them
/// hear how things are when the node is back.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn whoever_follows_hears_soon_that_nobody_knows() {
    let mut world = with_lamp(43);
    world.run(10 * SECOND);
    let follower = follow(&mut world, RELAY);
    world.stop_node(1);
    world.lets_node_rest(10 * MINUTE);
    let hash = world.hash(1);
    world.begin(world.wish(hash, switched(true)));
    let unknown = Reply::State(RELAY, State::OutOfDate);
    // Somebody else comes in between. That must not take the news away from the first one.
    world.run(SECOND);
    let second = follow(&mut world, RELAY);
    world.run(SECOND);
    assert_eq!(&world.heard(follower)[1..], from_ref(&unknown));
    assert_eq!(world.heard(second), from_ref(&unknown));
    world.run(5 * MINUTE);
    assert_eq!(relay(&mut world), Some(State::OutOfDate));
    let later = follow(&mut world, RELAY);
    assert_eq!(world.heard(later), from_ref(&unknown));
    world.run(6 * MINUTE);
    let off = Reply::State(RELAY, State::Values(vec![Owned::Truth(false)], 0));
    for client in [follower, second, later] {
        let heard = world.heard(client);
        let since = heard.rsplit(|reply| *reply == unknown).next();
        let is_right = since.is_some_and(|it| !it.is_empty() && it.iter().all(|it| *it == off));
        assert!(is_right, "{heard:?}");
    }
}

/// A node also reports when nothing has changed, and the Head asks after every command. Whoever follows
/// hears of that only if something is different.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn whoever_follows_hears_only_of_changes() {
    let mut world = with_lamp(46);
    world.run(10 * SECOND);
    let follower = follow(&mut world, RELAY);
    for on in [false, true, true, false, false, true] {
        world.want(1, switched(on));
        world.run(SECOND);
    }
    world.run(5 * MINUTE);
    let heard = world.heard(follower);
    let values = heard.iter().map(|reply| match reply {
        Reply::State(RELAY, State::Values(values, _)) => values[..] == [Owned::Truth(true)],
        other => panic!("{other:?}"),
    });
    assert_eq!(values.collect::<Vec<_>>(), [false, true, false, true]);
}

/// The count of an event begins anew with every start of the node. So it can be the same as before, and
/// whoever follows hears of the press all the same.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_press_is_news_also_if_the_count_is_the_same() {
    let mut world = with_lamp(48);
    world.run(SECOND);
    gets_the_button(&mut world);
    let follower = follow(&mut world, BUTTON);
    world.run(MINUTE);
    for _ in 0..2 {
        world.press();
        world.run(100);
        world.stop_node(3);
        world.run(3 * SECOND);
    }
    // After the second start the Head has to wait before it follows everything anew. By then the
    // button was pressed again, and that is the first time in this life of the node, too.
    world.press();
    world.run(MINUTE);
    let heard = world.heard(follower);
    let is_press = |it: &&Reply| matches!(it, Reply::State(_, State::Event { is_new: true, .. }));
    assert_eq!(heard.iter().filter(is_press).count(), 3, "{heard:?}");
}

/// The node was started again, so the Head follows everything anew. If that gets lost and the Head has
/// to give it up, nothing is followed for a while. Whoever wants to hear of changes gets to know that.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_believes_in_a_follow_that_is_gone() {
    let mut world = with_lamp(44);
    world.run(20 * SECOND);
    let follower = follow(&mut world, TEMPERATURE);
    lose_follows(&mut world);
    world.stop_node(1);
    world.run(3 * SECOND);
    let hash = world.hash(1);
    world.begin(world.wish(hash, Want::Read(RELAY)));
    world.run(2 * SECOND);
    let gone = Reply::NoState(TEMPERATURE, Cause::Silence);
    assert_eq!(world.heard(follower).last(), Some(&gone));
    world.loses = None;
    world.run(4 * SECOND);
    let last = world.heard(follower).pop();
    assert!(matches!(last, Some(Reply::State(..))), "{last:?}");
}

/// The link is slow, and somebody asks the next thing as soon as the last one is answered. What they
/// want goes first. But the Head gets to its own requests all the same, one after the other.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn one_person_cannot_keep_the_head_from_its_own_requests() {
    let mut world = with_lamp(42);
    world.trouble.way = 1_500;
    let is_known = |world: &mut World| matches!(relay(world), Some(State::Values(..)));
    let end = world.now + 2 * MINUTE;
    while !is_known(&mut world) {
        assert!(world.now < end, "the Head does not get to follow the relay");
        world.want(1, Want::Read(TEMPERATURE));
    }
    // It is the same with what it wants to know after a command. Somebody switches the relay every
    // five seconds, and that is less than twice the way there and back.
    let follower = follow(&mut world, RELAY);
    let hash = world.hash(1);
    for count in 0..20 {
        world.begin(world.wish(hash, switched(count % 2 == 0)));
        world.run(5 * SECOND);
    }
    let heard = world.heard(follower);
    let is_value = |it: &&Reply| matches!(it, Reply::State(_, State::Values(..)));
    let count = heard.iter().filter(is_value).count();
    assert!(count > 10, "{count}, {heard:?}");
}

/// How many questions of the Head to follow something have gone out since then, the copies left out.
fn questions(world: &World, since: usize) -> usize {
    let to_node = world.taken[since..]
        .iter()
        .filter(|(to, _)| *to == Side::Node);
    let all = to_node.filter_map(|(_, datagram)| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        (read.code == Code::FETCH).then_some(read.id)
    });
    all.collect::<BTreeSet<_>>().len()
}

/// Two people look at the temperature all the time. The link loses nothing, and each of them waits
/// for the answer, so there is always one of the two who wants something. The Head gets to its own
/// request all the same: it asks how the relay is after somebody has switched it once.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_crowd_does_not_keep_the_head_from_its_own_requests() {
    let mut world = with_lamp(49);
    world.trouble.way = 20;
    world.run(20 * SECOND);
    let follower = follow(&mut world, RELAY);
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| Want::Read(TEMPERATURE));
    crowd.run(&mut world, SECOND);
    let hash = world.hash(1);
    world.begin(world.wish(hash, switched(true)));
    // Each of them waits for 80 ms, and the Head for twenty times as long.
    crowd.run(&mut world, 1_900);
    let on = Reply::State(RELAY, State::Values(vec![Owned::Truth(true)], 0));
    assert_eq!(world.heard(follower)[1..], [on]);
}

/// The same two on a link that takes a second, and the node comes back with other firmware. It refuses
/// what they want, because that is made for the old one. So the Head reads its descriptor before
/// anybody else asks in vain.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn after_a_refusal_the_head_reads_the_descriptor_first() {
    let mut world = with_lamp(56);
    (world.trouble.way, world.keeps_port) = (500, true);
    world.run(20 * SECOND);
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| Want::Read(TEMPERATURE));
    crowd.run(&mut world, MINUTE);
    assert_eq!(crowd.in_vain, 0);
    world.stop_node(2);
    let is_there = |line: &String| line.ends_with("it runs other firmware, and offers the same");
    while !world.log().iter().any(is_there) {
        assert!(crowd.in_vain <= 1, "{}", crowd.in_vain);
        crowd.run(&mut world, 100);
    }
    // From now on their wishes are made for the new one.
    crowd.hash = world.hash(2);
    crowd.run(&mut world, MINUTE);
    assert_eq!(crowd.in_vain, 1);
}

/// The node comes back with other firmware, and the Head gets no answer to anything that it asks by
/// itself. It goes first once after each refusal, and then it is the turn of the people again. So they
/// go on hearing that they are refused, and do not only wait.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_keeps_nobody_out_with_its_own_requests() {
    let mut world = with_lamp(58);
    (world.trouble.way, world.keeps_port) = (20, true);
    world.run(20 * SECOND);
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| Want::Read(TEMPERATURE));
    world.stop_node(2);
    world.loses = Some(Box::new(|to, datagram| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        match to {
            Side::Node => read.code == Code::FETCH,
            // Only the answer with the descriptor is so long.
            Side::Head => datagram.len() > 100,
        }
    }));
    // By then the Head follows nothing any more, and wants all of that at once.
    crowd.run(&mut world, 3 * MINUTE);
    let before = crowd.waited.len();
    crowd.run(&mut world, MINUTE);
    let has_heard = |waited: &&u64| **waited < 10 * SECOND;
    let heard = crowd.waited[before..].iter().filter(has_heard).count();
    assert!(heard >= 3, "{heard}");
}

/// Two people switch the relay all the time. Now and then the Head asks how it is, so whoever follows
/// it goes on hearing of that. And each of the two waits for the other one, and now and then for a
/// question of the Head.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_crowd_hardly_waits_for_the_head() {
    let mut world = with_lamp(50);
    world.trouble.way = 20;
    world.run(20 * SECOND);
    let follower = follow(&mut world, RELAY);
    let before = world.taken.len();
    let mut crowd = Crowd::new(&mut world, 1, 2, |number| switched(number % 6 < 3));
    crowd.run(&mut world, MINUTE);
    // Each request takes 40 ms.
    let waited = crowd.waited;
    let longest = waited.iter().max().expect("they have their answers");
    assert!(*longest <= 3 * 40 + 1, "{longest} ms");
    // While each of them has twenty answers, the Head has one.
    let questions = questions(&world, before);
    let expected = waited.len() / (2 * 20 + 1);
    assert!(questions.abs_diff(expected) <= 2, "{questions}, {expected}");
    // It is another way every three commands, and nobody hears that nobody knows.
    let heard = world.heard(follower);
    let is_value = |reply: &Reply| matches!(reply, Reply::State(_, State::Values(..)));
    assert!(heard.iter().all(is_value), "{heard:?}");
    assert!(heard.len() > 10, "{}", heard.len());
}

/// Five people give one command after the other, and an answer takes between 1.4 and 2.1 seconds. So
/// each of them waits for nine seconds, and there is no time left for a question of the Head: it
/// costs each of them a command or two. That must be seldom, but not never.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_costs_people_little_if_the_link_is_full() {
    let mut world = with_lamp(55);
    (world.trouble.way, world.trouble.slow) = (704, 352);
    world.run(MINUTE);
    let before = world.taken.len();
    let mut crowd = Crowd::new(&mut world, 1, 5, |number| switched(number % 6 < 3));
    crowd.run(&mut world, 30 * MINUTE);
    let (all, late) = (crowd.waited.len(), crowd.in_vain);
    assert!(all > 900 && late * 10 <= all, "{late} of {all}");
    let questions = questions(&world, before);
    assert!((5..20).contains(&questions), "{questions}");
}

/// An answer takes three and a half seconds, and a program gives a command every two, whatever has come
/// of the others. So all of them wait until it is too late. For the Head that counts as ten seconds, so it
/// has its turn after 200 seconds. That is so as well if it asks what has come of a command that it has
/// given up.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_has_its_turn_after_200_seconds_at_the_latest() {
    let mut world = with_lamp(59);
    world.run(20 * SECOND);
    world.trouble.way = 1_750;
    let hash = world.hash(1);
    let goes_on = |world: &mut World, commands: usize| {
        for number in 0..commands {
            world.begin(world.wish(hash, switched(number % 6 < 3)));
            world.run(2 * SECOND);
        }
    };
    goes_on(&mut world, 100);
    let before = world.taken.len();
    goes_on(&mut world, 1_800);
    let questions = questions(&world, before);
    assert!((17..=18).contains(&questions), "{questions}");
}

/// Two people go on without a pause, and an answer takes three and a half seconds. From their answers
/// the Head knows that, and gives its question enough time. After two seconds it would give it up, both
/// of them would have waited for nothing, and it would be minutes until the next one.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_gives_its_question_enough_time_on_a_slow_link() {
    let mut world = with_lamp(57);
    world.run(20 * SECOND);
    let follower = follow(&mut world, RELAY);
    world.trouble.way = 1_750;
    let before = world.taken.len();
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| switched(true));
    while questions(&world, before) == 0 {
        assert!(crowd.waited.len() < 50, "the Head does not have its turn");
        crowd.run(&mut world, SECOND);
    }
    crowd.run(&mut world, 5 * SECOND);
    let on = Reply::State(RELAY, State::Values(vec![Owned::Truth(true)], 0));
    assert!(
        world.heard(follower).contains(&on),
        "{:?}",
        world.heard(follower)
    );
}

/// Two people go on without a pause, and every question of the Head gets lost. Each time it goes before
/// one of them, its question gets more time than the last one, up to nine and a half seconds.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_question_without_an_answer_gets_more_time_in_a_crowd_as_well() {
    let mut world = with_lamp(61);
    world.trouble.way = 20;
    world.run(20 * SECOND);
    lose_follows(&mut world);
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| Want::Read(TEMPERATURE));
    let hash = world.hash(1);
    world.begin(world.wish(hash, switched(true)));
    crowd.run(&mut world, 45 * SECOND);
    let seconds = crowd.waited.iter().map(|waited| waited / SECOND);
    let mut held_up: Vec<_> = seconds.filter(|seconds| *seconds > 0).collect();
    held_up.dedup();
    assert_eq!(held_up, [2, 4, 8, 9]);
}

/// The wish for a new key goes before everything else. Otherwise people who go on without a pause
/// could wear out the key that the two have.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_crowd_does_not_wear_out_the_key() {
    let mut world = with_lamp(54);
    world.trouble.way = 20;
    // Then the node does not have to wait before the next handshake.
    world.run(2 * MINUTE);
    // This is a report. An answer to one of these people would cost nothing when it comes again.
    let forged = world.forged();
    let mut crowd = Crowd::new(&mut world, 1, 2, |_| Want::Read(TEMPERATURE));
    crowd.run(&mut world, SECOND);
    uses_up_half_of_the_key(&mut world, forged);
    assert_eq!(sessions(&world), 1);
    crowd.run(&mut world, SECOND);
    assert_eq!(sessions(&world), 2);
}

/// With the third firmware every command goes out twice, because the node wants a proof that it is new.
/// That goes back at once, also if the Head has its turn by then. So there are only whole commands
/// between two questions of the Head.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_proof_does_not_wait_for_the_head() {
    let mut world = with_lamp(52);
    world.run(SECOND);
    gets_the_button(&mut world);
    (world.trouble.way, world.trouble.slow) = (18, 4);
    world.run(20 * SECOND);
    let before = world.taken.len();
    let mut crowd = Crowd::new(&mut world, 3, 2, |number| switched(number % 6 < 3));
    crowd.run(&mut world, 2 * MINUTE);
    let requests = world.taken[before..].iter();
    let requests = requests.filter(|(to, datagram)| *to == Side::Node && is_request(datagram));
    let is_question = requests.map(|(_, datagram)| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        read.code == Code::FETCH
    });
    let is_question: Vec<_> = is_question.collect();
    let mut between: Vec<_> = is_question.split(|it| *it).map(<[_]>::len).collect();
    // The last command can still be under way.
    between.pop();
    // Each of the two waits for four answers, two for the other one and two of their own, and the Head for
    // twenty times as many. They do not all take the same time.
    let is_whole = |count: &usize| count.is_multiple_of(2) && (70..=90).contains(count);
    let is_right = between.len() > 10 && between.iter().all(is_whole);
    assert!(is_right, "{between:?}");
}

/// The node was started again, and the answer to its question gets lost. So it wants a proof that a
/// request is not from before. It gives one challenge in ten seconds, and somebody has just used that
/// up with an old request. What a person wants then, the node acknowledges, and the challenge comes
/// when the ten seconds are over. They get their answer, and need not ask twice
/// (`spec/02-session.md`, section 1.5). If it was a command, that is over by then. But the question
/// after it brings another challenge (`spec/03-node-interface.md`, section 4.3).
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_question_that_the_node_has_acknowledged_gets_its_answer() {
    for (want, seconds) in [(Want::Read(RELAY), 10), (switched(false), 20)] {
        let mut world = with_lamp(51);
        (world.trouble.way, world.keeps_port) = (50, true);
        world.run(MINUTE);
        let mut taken = world.taken.iter();
        let old = taken.rfind(|(to, datagram)| *to == Side::Node && is_request(datagram));
        let old = old.expect("there is one").1.clone();
        world.loses = Some(Box::new(|to, datagram| {
            to == Side::Node && is_protected(datagram) && !is_request(datagram)
        }));
        world.stop_node(1);
        world.run(2 * SECOND + 10);
        world.somebody_sends_to_node(&old);
        world.run(5);
        let asked = world.now;
        let heard = world.want(1, want);
        let off = Reply::State(RELAY, State::Values(vec![Owned::Truth(false)], 0));
        let unknown = Reply::Outcome(Outcome::Unknown(Cause::Silence));
        let expected = match seconds {
            10 => vec![off, Reply::Done],
            _ => vec![unknown, off, Reply::Done],
        };
        assert_eq!(heard, expected);
        let took = world.now - asked;
        let expected = seconds * SECOND + 100..seconds * SECOND + 300;
        assert!(expected.contains(&took), "{took} ms");
    }
}

/// An acknowledgement is not protected, so somebody else can send it in the name of the node. Then a
/// person waits for 15 seconds from then on, and that is all, whatever others want meanwhile.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_waits_for_ever_for_what_was_acknowledged() {
    let mut world = with_lamp(53);
    world.run(20 * SECOND);
    world.stop_node(1);
    world.lets_node_rest(10 * MINUTE);
    let hash = world.hash(1);
    let client = world.begin(world.wish(hash, Want::Read(TEMPERATURE)));
    world.run(9 * SECOND);
    let question = &world.taken.last().expect("it has gone out").1;
    let id = Datagram::read(question).expect("it can be read").id;
    world.somebody_sends_to_head(&Datagram::empty(Kind::Acknowledgement, id));
    world.run(5 * SECOND);
    world.begin(world.wish(hash, Want::Read(RELAY)));
    world.run(10 * SECOND - 1);
    assert_eq!(world.heard(client), []);
    world.run(1);
    let silence = Reply::NoState(TEMPERATURE, Cause::Silence);
    assert_eq!(world.heard(client), [silence, Reply::Done]);
}

/// Somebody presses Ctrl-C. What has not gone out yet does not go out any more. And if the node
/// wants a proof first, it does not get one.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_does_anything_for_somebody_who_has_left() {
    let mut world = with_lamp(21);
    world.run(SECOND);
    // Nobody knows what comes of this one, and nobody wants to know how the relay is after that.
    world.loses = Some(Box::new(|to, _| to == Side::Head));
    let hash = world.hash(1);
    let client = world.begin(world.wish(hash, Want::Invoke(TOGGLE, vec![])));
    world.run(SECOND);
    world.leaves(client);
    world.run(10 * SECOND);
    world.loses = None;
    world.run(2 * MINUTE);
    let unknown = Reply::Outcome(Outcome::Unknown(Cause::Silence));
    assert_eq!(world.heard(client), [unknown, Reply::Done]);

    gets_the_button(&mut world);
    world.run(MINUTE);
    let hash = world.hash(3);
    let before = world.deeds();
    let toggle = world.wish(hash, Want::Invoke(TOGGLE, vec![]));
    let line = "lamp: toggle (3): nothing has come of it: whoever wanted it is gone";
    let gone = |world: &World| world.log().iter().filter(|it| *it == line).count();

    // The first one has gone out, and the next two wait for its answer.
    world.trouble.way = 600;
    let clients = [0; 3].map(|_| world.begin(toggle.clone()));
    world.leaves(clients[1]);
    assert_eq!(gone(&world), 1);
    world.run(5 * SECOND);
    let is_done = |world: &World, client| {
        let heard = world.heard(client);
        matches!(heard.first(), Some(Reply::Outcome(Outcome::Done(_))))
    };
    assert!(is_done(&world, clients[0]) && is_done(&world, clients[2]));
    assert_eq!(world.deeds(), before + 2);

    // The node was started again, so it does not know whether the next command is new. When it says
    // so, its person is gone.
    world.stop_node(3);
    world.until(MINUTE, "the node works", |it| it.works(3));
    world.run(MINUTE);
    let before = world.deeds();
    let client = world.begin(world.wish(hash, Want::Invoke(TOGGLE, vec![])));
    world.run(SECOND);
    world.leaves(client);
    // Every connection ends one day. The end of another one does not bring this person back.
    world.leaves(clients[0]);
    world.run(20 * SECOND);
    assert_eq!((world.deeds(), gone(&world)), (before, 2));
}

/// The node switches the relay and loses its power right after that. The conversation writes the
/// property once more by itself, and the node wants a proof that this is new. So what it refuses is
/// the second request, and nobody knows what has come of the first
/// (`spec/03-node-interface.md`, section 4.1).
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_refusal_can_hide_that_it_was_done() {
    let mut world = with_lamp(37);
    world.run(SECOND);
    gets_the_button(&mut world);
    world.run(MINUTE);
    world.keeps_port = true;
    // The first answer brings the value for the proof. The second one says that it is done, and gets
    // lost.
    let count = Cell::new(0);
    world.loses = Some(Box::new(move |to, datagram| {
        let read = Datagram::read(datagram).expect("both write what can be read");
        let is_answer = to == Side::Head && read.kind == Kind::Acknowledgement;
        count.set(count.get() + usize::from(is_answer && is_protected(datagram)));
        is_answer && count.get() == 2
    }));
    let (before, hash) = (world.deeds(), world.hash(3));
    let on = Want::Write(RELAY, vec![Owned::Truth(true)]);
    let client = world.begin(world.wish(hash, on));
    world.run(100);
    assert_eq!(world.deeds(), before + 1);
    world.stop_node(3);
    // The person has seen the light, and does not wait for the answer.
    world.leaves(client);
    world.run(20 * SECOND);
    let unknown = Reply::Outcome(Outcome::Unknown(Cause::Left));
    assert_eq!(world.heard(client), [unknown, Reply::Done]);
    assert_eq!(world.deeds(), before + 1);
}

/// While a node is away, the Head asks for what it cannot follow any more, and repeats that less
/// and less often. When the node is back, a person must not have to wait for the next copy.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_waits_for_what_the_head_wants_itself() {
    for seconds in (5..=200).step_by(5) {
        let mut world = with_lamp(1000 + seconds);
        world.run(MINUTE);
        world.stop_node(1);
        world.lets_node_rest(seconds * SECOND);
        world.run(seconds * SECOND + 500);
        assert!(world.works(1), "after {seconds} s");
    }
    // The same goes for another key, if half of the present one is used up.
    for seconds in [20, 35, 50] {
        let mut world = with_lamp(1000 + seconds);
        world.run(10 * SECOND);
        world.stop_node(1);
        world.lets_node_rest(seconds * SECOND);
        let forged = world.forged();
        uses_up_half_of_the_key(&mut world, forged);
        world.run(seconds * SECOND + 500);
        assert!(world.works(1), "after {seconds} s");
    }
}

/// The node is away in the middle of a beginning, and the Head gives up its request because
/// somebody wants something. The node is back right after that and has nothing to say. So the Head
/// has to come back to it by itself.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_comes_back_to_what_it_has_given_up() {
    let mut world = with_lamp(30);
    // None of its follows runs out before the end of this.
    world.run(10 * SECOND);
    let follower = follow(&mut world, TEMPERATURE);
    let is_cut = Rc::new(Cell::new(false));
    let cut = is_cut.clone();
    world.loses = Some(Box::new(move |to, datagram| {
        // From the first request of the Head on.
        cut.set(cut.get() || (to == Side::Node && is_request(datagram)));
        cut.get()
    }));
    world.stop_node(1);
    while !is_cut.get() {
        world.run(100);
    }
    let hash = world.hash(1);
    world.begin(world.wish(hash, Want::Read(TEMPERATURE)));
    world.run(11 * SECOND);
    world.loses = None;
    // The temperature changes every two seconds, and it takes ten until the next beginning.
    let before = world.heard(follower).len();
    world.run(15 * SECOND);
    assert!(world.heard(follower).len() > before + 1);
}

/// Somebody between the two passes on all messages, and then no more. So the Head has learned a
/// wrong address, and knows the right one only from before.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nobody_can_part_the_two_with_a_wrong_address() {
    let mut world = with_lamp(9);
    world.run(5 * MINUTE);
    world.is_passed_on = true;
    // The node learns a wrong address as well, and wants to store it. That fails at first.
    world.node_disk().refuses_file = Some("session");
    world.run(3 * MINUTE);
    assert_eq!(world.node_disk().refuses_file, None);
    world.stop_head();
    world.until(2 * MINUTE, "the node works", |it| it.works(1));
    world.is_passed_on = false;
    // The node itself hears nothing that would make it speak.
    world.loses = Some(Box::new(|to, datagram| {
        to == Side::Head && is_request(datagram)
    }));
    assert!(world.works(1));
}

/// The Head could not store where the node is now, and tries it again. Otherwise it would call the
/// node at the wrong place after its next start.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn an_address_that_was_not_stored_is_stored_later() {
    let mut world = with_lamp(35);
    world.run(MINUTE);
    let writes = world.head_disk(|disk| {
        disk.refuses = Some((disk.writes, 1));
        disk.writes
    });
    world.stop_node(1);
    world.run(MINUTE);
    // The one that failed, and the one that worked.
    assert_eq!(world.head_disk(|disk| disk.writes), writes + 2);
    world.stop_head();
    world.until(92 * SECOND, "the node works", |it| it.works(1));
}

/// The node is told a wrong address of its Head, and the last one that it has learned is wrong,
/// too. So it needs the one before that, also after a handshake and after a start.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_keeps_both_addresses_that_it_has_learned() {
    // The power fails right after the handshake, or long after it.
    for time in [0, 3 * MINUTE] {
        let mut world = with_lamp(27);
        world.run(5 * MINUTE);
        world.is_passed_on = true;
        world.run(3 * MINUTE);
        world.stop_head();
        world.until(2 * MINUTE, "the node works", |it| it.works(1));
        world.run(time);
        world.is_passed_on = false;
        world.stated_port = 9;
        world.stop_node(1);
        // The Head does not know where the node is now, so the node has to find it.
        world.run(2 * SECOND);
        world.until(10 * SECOND, "the node works", |it| it.works(1));
    }
}

/// The node cannot store the result of a handshake. Then it has no session, because the Head has
/// ended the old one, and it tries to store the same once more a minute later.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_says_nothing_until_its_session_is_stored() {
    let mut world = with_lamp(11);
    world.run(5 * MINUTE);
    world.stop_head();
    world.node_disk().refuses_file = Some("session");
    world.until(3 * MINUTE, "the write has failed", |it| {
        it.node_disk().refuses_file.is_none()
    });
    let before = world.taken.len();
    world.run(50 * SECOND);
    let mut after = world.taken[before..].iter();
    assert!(after.all(|(to, datagram)| *to == Side::Node || !is_protected(datagram)));
    world.until(30 * SECOND, "the node works", |it| it.works(1));
}

/// Files can be lost or damaged. Then the Head must not go on as if everything were in order, and
/// the owner has to be able to throw out every node.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_damaged_file_hides_nothing() {
    let mut world = with_lamp(14);
    world.run(SECOND);
    let find = |world: &World, folder: &str| {
        world.head_disk(|disk| {
            let mut names = disk.files.keys();
            names
                .find(|name| name.starts_with(folder))
                .cloned()
                .expect("there is one")
        })
    };
    let (entry, keys) = (find(&world, "nodes/"), find(&world, "keys/"));
    let id = entry.strip_prefix("nodes/").expect("a folder").to_owned();
    let whole = world.head_disk(|disk| disk.files.clone());
    // The first byte of a file is another one, or the file is gone.
    let spoil = |world: &mut World, file: &str, is_gone: bool| {
        world.stop_head();
        world.head_disk(|disk| {
            disk.files = whole.clone();
            match is_gone {
                true => _ = disk.files.remove(file),
                false => disk.files.get_mut(file).expect("it is there")[0] ^= 1,
            }
        });
    };

    // The offer that waits for the owner stands at the end of the entry.
    world.stop_node(3);
    world.run(MINUTE);
    let shown = world.offer(3);
    assert_eq!(standing(&mut world), Some(Standing::SetAside(shown)));
    world.head_disk(|disk| {
        let entry = disk.files.get_mut(&entry).expect("it is there");
        // The last two bytes are one number.
        let at = entry.len() - 2;
        entry[at] ^= 0xff;
    });
    world.stop_head();
    world.run(5 * SECOND);
    let why = "its descriptor is damaged".to_owned();
    let listed = world.ask(Ask::Nodes);
    assert_eq!(listed, [Reply::LeftOut(id.clone(), why), Reply::Done]);
    world.stop_node(1);

    // Without these the Head does not start, also if its credential is gone as well.
    for file in ["identity", "withdrawn"] {
        spoil(&mut world, file, false);
        let why = world.would_start().unwrap_err();
        assert!(why.contains("only a new realm"), "{why}");
    }
    // The owner's program has the credential as well, so the owner hears how it comes back. If one of
    // the private keys of the Head is another one, nothing helps, and the owner hears that, too. Most
    // of the bytes in these two files can be wrong, and the file still looks whole.
    let mut looks_whole = 0;
    for file in ["realm", "identity"] {
        for place in 0..whole[file].len() {
            world.head_disk(|disk| {
                disk.files = whole.clone();
                disk.files.get_mut(file).expect("it is there")[place] ^= 1;
            });
            let why = world.would_start().unwrap_err();
            let is_right = match file {
                "realm" => {
                    why.starts_with("the file head/realm is damaged. Erase head/realm")
                        && !why.contains("only a new realm")
                }
                _ => why.contains("the file head/identity is damaged. Without a copy"),
            };
            assert!(is_right, "{file}, {place}: {why}");
            looks_whole += usize::from(why.contains("do not belong together. Erase head/realm"));
        }
    }
    assert_eq!(looks_whole, 64, "the bytes of the two private keys");
    for file in ["identity", "withdrawn"] {
        spoil(&mut world, file, true);
        assert!(world.would_start().is_err(), "{file}");
        world.head_disk(|disk| disk.files.remove("realm"));
        assert!(world.would_start().is_err(), "{file}");
    }
    // If it is only the credential, the owner brings it once more, and all nodes are back.
    spoil(&mut world, "realm", true);
    world.run(5 * SECOND);
    assert_eq!(world.ask(Ask::Nodes), [Reply::Refused(Why::NoRealm)]);
    assert_eq!(world.join(), [Reply::Done]);
    assert_eq!(standing(&mut world), Some(Standing::InUse));

    // Nobody reaches a node without its keys, and the owner hears why.
    for is_gone in [true, false] {
        spoil(&mut world, &keys, is_gone);
        world.run(5 * SECOND);
        assert_eq!(standing(&mut world), Some(Standing::WithoutKeys));
        let refused = [Reply::Refused(Why::NoKeys)];
        assert_eq!(world.want(1, Want::Read(TEMPERATURE)), refused);
    }
    assert_eq!(world.ask(Ask::Withdraw("lamp".into())), [Reply::Done]);
    world.forget_what_was_shown();

    // Of one with a damaged entry only the ID is known.
    spoil(&mut world, &entry, false);
    world.run(5 * SECOND);
    let listed = world.ask(Ask::Nodes);
    let why = "its file is damaged".to_owned();
    assert_eq!(listed, [Reply::LeftOut(id.clone(), why), Reply::Done]);
    // If the owner admits this node once more, everything is in order again.
    let another = |world: &mut World, key: Vec<u8>| {
        let (name, tags, descriptor) = ("lamp".into(), vec![], world.offer(1));
        let admit = Ask::Admit {
            name,
            tags,
            key,
            descriptor,
        };
        matches!(world.ask(admit)[..], [Reply::Admitted(_)])
    };
    let node_key = world.node_key.clone();
    assert!(another(&mut world, node_key));
    let listed = world.ask(Ask::Nodes);
    assert!(matches!(listed[..], [Reply::Node(_), Reply::Done]));

    spoil(&mut world, &entry, false);
    world.run(5 * SECOND);
    // Its name is free. If its file can be read again, there are two of them, and nobody can say
    // any more which one is meant. So neither of them has that name, also after another start.
    assert!(another(&mut world, public_key(2).1));
    world.head_disk(|disk| disk.files.insert(entry.clone(), whole[&entry].clone()));
    for _ in 0..2 {
        world.stop_head();
        world.run(5 * SECOND);
        let listed = world.ask(Ask::Nodes);
        let names = listed.iter().filter_map(|reply| match reply {
            Reply::Node(view) => Some(view.name.clone()),
            _ => None,
        });
        let names: BTreeSet<_> = names.collect();
        assert!(names.len() == 2 && !names.contains("lamp"), "{names:?}");
        assert!(names.contains(&format!("lamp-{}", &id[..8])));
    }
    // That stays so when one of them is gone.
    let name = format!("lamp-{}", &id[..8]);
    assert_eq!(world.ask(Ask::Withdraw(name)), [Reply::Done]);
    world.stop_head();
    world.run(5 * SECOND);
    let nobody = world.ask(Ask::Node("lamp".into()));
    assert_eq!(nobody, [Reply::Refused(Why::NoNode)]);
    world.forget_what_was_shown();

    spoil(&mut world, &entry, false);
    world.run(5 * SECOND);
    let unknown = world.ask(Ask::Withdraw(id[1..].into()));
    assert_eq!(unknown, [Reply::Refused(Why::NoNode)]);
    // The keys go, too, also if the power fails right before that.
    world.head_disk(|disk| disk.cuts = BTreeMap::from([(disk.writes + 1, Left::Nothing)]));
    assert_eq!(world.ask(Ask::Withdraw(id)), [Reply::Done]);
    assert!(world.head_disk(|disk| disk.files.contains_key(&keys)));
    world.run(5 * SECOND);
    assert!(!world.head_disk(|disk| disk.files.contains_key(&keys)));
    // The file of that one is still damaged. But it is withdrawn, so nobody has to do anything.
    let listed = world.ask(Ask::Nodes);
    let is_left_out = |it: &Reply| matches!(it, Reply::LeftOut(..));
    assert!(!listed.iter().any(is_left_out), "{listed:?}");
}

/// After each start the Head looks at the credential of every node again, and whether a file is about
/// the node after which it is called. Whatever does not pass is left out, and the owner sees that.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_looks_at_every_entry_again() {
    let mut world = with_lamp(36);
    world.run(SECOND);
    let files = world.head_disk(|disk| disk.files.clone());
    let mut names = files.keys().filter_map(|name| name.strip_prefix("nodes/"));
    let lamp = names.next().expect("there is one").to_owned();
    let whole = files[&format!("nodes/{lamp}")].clone();
    // One byte of its credential is another one.
    let mut forged = whole.clone();
    forged[100] ^= 1;
    for (id, content) in [(lamp, forged), ("ab".repeat(32), whole)] {
        world.stop_head();
        world.head_disk(|disk| {
            disk.files = files.clone();
            disk.files.insert(format!("nodes/{id}"), content);
        });
        world.run(5 * SECOND);
        let listed = world.ask(Ask::Nodes);
        let is_left_out = |it: &Reply| matches!(it, Reply::LeftOut(other, _) if *other == id);
        assert!(listed.iter().any(is_left_out), "{listed:?}");
    }
}

/// The records of a node can be lost or damaged, too. Then it must not become another node, and
/// never use a number twice.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_does_not_begin_anew_because_something_is_gone() {
    let mut world = with_lamp(17);
    world.run(5 * MINUTE);
    let before = world.node_disk().files.clone();
    for name in ["identity", "realm", "session"] {
        for is_gone in [false, true] {
            world.stop_node(1);
            world.lets_node_rest(MINUTE);
            let files = &mut world.node_disk().files;
            match is_gone {
                true => _ = files.remove(name),
                false => files.get_mut(name).expect("it is there")[0] ^= 1,
            }
            let status = match (name, is_gone) {
                ("realm", true) => NOT_ADMITTED,
                _ => DAMAGED,
            };
            assert_eq!(world.node_would_start(), status, "{name}");
            let has_it = world.node_disk().files.contains_key(name);
            assert_eq!(has_it, !is_gone, "it has made another {name}");
            world.node_disk().files = before.clone();
        }
    }

    // Another implementation of a Head may choose an empty ID for itself (`spec/02-session.md`,
    // section 3.4). The node can read what it has stored then.
    world.stop_node(1);
    world.lets_node_rest(MINUTE);
    let (_, id) = world.question();
    let stored = [&[0x40 + id.len() as u8][..], &id].concat();
    let record = world.node_disk().files.get_mut("session");
    let record = record.expect("it is there");
    let at = record.windows(stored.len()).position(|it| it == stored);
    let at = at.expect("it is in there");
    record.splice(at..at + stored.len(), [0x40]);
    assert_eq!(world.node_would_start(), 0);
    world.node_disk().files = before.clone();

    // Without its number the session is of no use. The node makes another one, and the world sees
    // to it that no number comes twice.
    for is_gone in [false, true] {
        world.until(3 * MINUTE, "the node works", |it| it.works(1));
        world.run(5 * MINUTE);
        world.stop_node(1);
        let files = &mut world.node_disk().files;
        let name = files
            .keys()
            .find(|name| name.starts_with("number-"))
            .cloned();
        let name = name.expect("there is one");
        match is_gone {
            true => _ = files.remove(&name),
            false => files.get_mut(&name).expect("it is there")[0] ^= 1,
        }
    }
    world.until(3 * MINUTE, "the node works", |it| it.works(1));
}

/// A computer can sleep in the middle of everything. Whoever wakes up has to take in first what has
/// arrived meanwhile, and only then what is due (`spec/02-session.md`, section 2.4).
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn an_answer_that_waits_counts_after_a_pause() {
    let mut world = with_lamp(18);
    world.run(MINUTE);
    world.trouble.way = 500;
    let follower = follow(&mut world, TEMPERATURE);
    // The answer to a command comes in the ten seconds, and the Head looks at it only after them.
    let hash = world.hash(1);
    let toggle = world.wish(hash, Want::Invoke(TOGGLE, vec![]));
    let client = world.begin(toggle);
    world.run(200);
    world.lets_stand_still(Side::Head, 15 * SECOND);
    world.run(16 * SECOND);
    let done = Reply::Outcome(Outcome::Done(vec![Owned::Truth(true)]));
    assert_eq!(world.heard(client), [done, Reply::Done]);
    // A report holds for a minute, and the next one is there.
    world.run(MINUTE);
    world.lets_stand_still(Side::Head, 80 * SECOND);
    world.run(90 * SECOND);
    let is_known = |reply: &Reply| matches!(reply, Reply::State(..));
    assert!(world.heard(follower).iter().all(is_known));

    // The node makes a handshake, and the answer waits behind something from a stranger.
    world.stop_node(1);
    world
        .node_disk()
        .files
        .retain(|name, _| !name.starts_with("number-"));
    world.run(2 * SECOND + 100);
    world.somebody_sends_to_node(b"\x40\x00\x12\x34");
    world.lets_stand_still(Side::Node, 50 * SECOND);
    world.run(50 * SECOND);
    world.until(10 * SECOND, "the node works", |it| it.works(1));
}

/// A node can make one handshake after the other, and each of them has to be stored. But a node
/// that does so must not wear out the disk of its Head.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_can_make_only_some_handshakes_in_a_minute() {
    let mut world = World::new(15);
    assert_eq!(world.join(), [Reply::Done]);
    assert!(world.admit("lamp"));
    let admitted = world.node_disk().files.clone();
    let before = world.head_disk(|disk| disk.writes);
    // It never shows that it has the next key, so the Head keeps the one of the admission as well.
    world.loses = Some(Box::new(|to, datagram| {
        to == Side::Head && is_protected(datagram)
    }));
    world.start_node();
    for _ in 0..60 {
        // It forgets its session, and begins again with the first key.
        world.run(SECOND);
        world.stop_node(1);
        world.brings_back(&admitted);
        world.run(2 * SECOND);
    }
    // Five handshakes in each of the three minutes, and where the node was then.
    let writes = world.head_disk(|disk| disk.writes) - before;
    assert!((15..=45).contains(&writes), "{writes} writes");
    world.loses = None;
    world.until(5 * MINUTE, "the node works", |it| it.works(1));
}

/// Somebody presses the button again and again. Everybody who follows it hears of that, but the log
/// of the Head has only so many lines for one node.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn a_node_cannot_fill_the_log() {
    let mut world = with_lamp(22);
    world.run(SECOND);
    gets_the_button(&mut world);
    world.run(2 * MINUTE);
    let follower = follow(&mut world, BUTTON);
    let before = world.log().len();
    for _ in 0..200 {
        world.press();
        world.run(200);
    }
    let is_new =
        |reply: &Reply| matches!(reply, Reply::State(_, State::Event { is_new: true, .. }));
    let heard = world.heard(follower).into_iter().filter(is_new).count();
    assert_eq!(heard, 200);
    let lines = world.log().len() - before;
    assert!((30..=60).contains(&lines), "{lines}");
    world.run(2 * MINUTE);
    world.press();
    world.run(SECOND);
    let log = world.log();
    let has = |end: &str| log.iter().any(|line| line.ends_with(end));
    // The log says so at once, and later how many there were.
    assert!(has("it says too much, and the next lines are left out"));
    assert!(has(" lines about what it said were left out"));
}

/// In another offer a number can mean something else. So what the Head remembers of an event ends with
/// the old one, and what has happened before the owner has approved the new one is no news.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn nothing_from_before_an_approval_is_news() {
    let mut world = with_lamp(32);
    world.run(SECOND);
    gets_the_button(&mut world);
    world.press();
    world.run(SECOND);
    // An offer without a button comes, and then the same one with a button again.
    for firmware in [1, 3] {
        world.run(10 * SECOND);
        world.stop_node(firmware);
        let set_aside = Some(Standing::SetAside(world.offer(firmware)));
        world.until(5 * MINUTE, "it is set aside", |it| {
            standing(it) == set_aside
        });
        if firmware == 3 {
            world.press();
            world.press();
            world.run(5 * SECOND);
        }
        let (node, hash) = ("lamp".into(), world.hash(firmware));
        assert_eq!(world.ask(Ask::Approve { node, hash }), [Reply::Done]);
        world.until(MINUTE, "the node works", |it| it.works(firmware));
    }
    world.run(MINUTE);
    let pressed = |world: &World| {
        let log = world.log();
        log.iter()
            .filter(|it| it.contains("button (4) has happened"))
            .count()
    };
    assert_eq!(pressed(&world), 1);
    world.press();
    world.run(SECOND);
    assert_eq!(pressed(&world), 2);
}

/// There is one question for the owner. The Head goes on looking at a node that is set aside, and
/// neither asks once more nor writes anything as long as that shows the same.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_owner_is_asked_once() {
    let mut world = with_lamp(33);
    world.run(MINUTE);
    world.keeps_port = true;
    world.stop_node(3);
    world.run(MINUTE);
    let before = world.head_disk(|disk| disk.writes);
    for _ in 0..5 {
        world.stop_node(3);
        world.run(MINUTE);
    }
    assert_eq!(world.head_disk(|disk| disk.writes), before);
    let is_asked = |line: &&String| line.contains("set aside, because");
    assert_eq!(world.log().iter().filter(is_asked).count(), 1);
}

/// The Head says that something is done only when it is stored.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn what_cannot_be_stored_is_not_done() {
    let mut world = World::new(10);
    // The next write fails, and then the power.
    let refused = |world: &mut World, ask: &dyn Fn(&mut World) -> Vec<Reply>| {
        world.head_disk(|disk| disk.refuses = Some((disk.writes, 1)));
        let said = ask(world);
        world.stop_head();
        world.run(5 * SECOND);
        said
    };
    let not_stored = [Reply::Refused(Why::NotStored)];
    assert_eq!(refused(&mut world, &|it| it.join()), not_stored);
    assert_eq!(world.join(), [Reply::Done]);

    let offer = world.offer(1);
    let admit = |world: &mut World| {
        world.ask(Ask::Admit {
            name: "lamp".into(),
            tags: vec![],
            key: public_key(1).1,
            descriptor: offer.clone(),
        })
    };
    // The registry, and then the shared key.
    assert_eq!(refused(&mut world, &admit), not_stored);
    assert_eq!(standing(&mut world), None);
    world.head_disk(|disk| disk.refuses = Some((disk.writes + 1, 1)));
    assert_eq!(admit(&mut world), not_stored);
    assert!(matches!(admit(&mut world)[..], [Reply::Admitted(_)]));
    let withdraw = |world: &mut World| world.ask(Ask::Withdraw("lamp".into()));
    let not_withdrawn = [Reply::Refused(Why::NotWithdrawn)];
    let follow = |world: &mut World| {
        let node = "lamp".into();
        world.begin(Ask::Follow { node, number: None })
    };
    // The node is out for now, and nobody hears that this is for good. Its name is not free.
    let follower = follow(&mut world);
    world.head_disk(|disk| disk.refuses = Some((disk.writes, 1)));
    assert_eq!(withdraw(&mut world), not_withdrawn);
    assert_eq!(world.heard(follower), not_withdrawn);
    assert_eq!(standing(&mut world), Some(Standing::OutForNow));
    assert_eq!(world.want(1, Want::Read(RELAY)), not_withdrawn);
    let another = Ask::Admit {
        name: "lamp".into(),
        tags: vec![],
        key: public_key(2).1,
        descriptor: offer.clone(),
    };
    assert_eq!(world.ask(another), [Reply::Refused(Why::NameTaken)]);
    world.stop_head();
    world.run(5 * SECOND);
    assert_eq!(standing(&mut world), Some(Standing::InUse));
    // The power fails before it is stored, and whoever follows the node has heard nothing.
    let follower = follow(&mut world);
    world.head_disk(|disk| disk.cuts = BTreeMap::from([(disk.writes, Left::Nothing)]));
    assert_eq!(withdraw(&mut world), []);
    assert_eq!(world.heard(follower), []);
    world.run(5 * SECOND);
    assert_eq!(standing(&mut world), Some(Standing::InUse));
    assert_eq!(withdraw(&mut world), [Reply::Done]);
    world.stop_head();
    world.run(5 * SECOND);
    assert_eq!(standing(&mut world), Some(Standing::Withdrawn));

    // And an approval.
    world.forget_what_was_shown();
    assert!(world.admit("lamp"));
    world.start_node();
    world.run(SECOND);
    world.stop_node(3);
    world.run(MINUTE);
    let hash = world.hash(3);
    let approve = |world: &mut World| {
        let node = "lamp".into();
        world.ask(Ask::Approve { node, hash })
    };
    assert_eq!(refused(&mut world, &approve), not_stored);
    let shown = world.offer(3);
    assert_eq!(standing(&mut world), Some(Standing::SetAside(shown)));
    assert_eq!(approve(&mut world), [Reply::Done]);
}

/// Everything that the owner does with a node, from the realm to the withdrawal. If something is
/// interrupted, the owner does it once more. Whatever the two programs have said is done stays so.
fn story(world: &mut World) {
    const LONG: u64 = 15 * MINUTE;
    let done = [Reply::Done];
    world.until(LONG, "the Head joins the realm", |it| it.join() == done);
    world.until(LONG, "the node is admitted", |it| it.admit("lamp"));
    world.start_node();
    world.until(LONG, "the node works", |it| it.works(1));
    world.run(2 * MINUTE);

    // Other firmware with the same offer: nobody has to do anything.
    world.stop_node(2);
    world.until(LONG, "the node works with other firmware", |it| it.works(2));

    // Another offer: the node waits for the owner. Whoever follows it hears of that.
    let follower = world.begin(Ask::Follow {
        node: "lamp".into(),
        number: None,
    });
    let head_stops = world.head_stops;
    world.stop_node(3);
    let set_aside = Standing::SetAside(world.offer(3));
    world.until(LONG, "the node is set aside", |it| {
        standing(it).as_ref() == Some(&set_aside)
    });
    let refused = world.want(2, Want::Read(TEMPERATURE));
    assert_eq!(refused, [Reply::Refused(Why::SetAside)]);
    if world.head_stops == head_stops {
        let heard = world.heard(follower);
        assert_eq!(heard.last(), Some(&Reply::Refused(Why::SetAside)));
    }
    let known = match &world.ask(Ask::Node("lamp".into()))[0] {
        Reply::Node(view) => view.states.len(),
        other => panic!("{other:?}"),
    };
    assert_eq!(known, 0, "the numbers may mean something else now");
    let hash = world.hash(3);
    let other = Ask::Approve {
        node: "lamp".into(),
        hash: world.hash(2),
    };
    assert_eq!(world.ask(other), [Reply::Refused(Why::OtherDescriptor)]);
    let mut is_approved = false;
    world.until(LONG, "the node works with its new offer", |it| {
        if standing(it).as_ref() == Some(&set_aside) {
            assert!(!is_approved, "it waits again for what was approved");
            let node = "lamp".into();
            is_approved = it.ask(Ask::Approve { node, hash }) == done;
        }
        it.works(3)
    });

    // Whoever still has the old descriptor in mind gets nothing.
    let outdated = world.want(1, Want::Read(TEMPERATURE));
    assert_eq!(outdated, [Reply::Refused(Why::OtherDescriptor)]);

    // A command that can do harm now, so it needs a proof.
    let on = || Want::Write(RELAY, vec![Owned::Truth(true)]);
    let is_done = [Reply::Outcome(Outcome::Done(vec![])), Reply::Done];
    world.until(LONG, "the relay is on", |it| it.want(3, on()) == is_done);
    world.press();
    world.until(LONG, "the Head hears of the button", |it| {
        it.log()
            .iter()
            .any(|line| line.contains("button (4) has happened"))
    });
    world.stop_head();
    world.until(LONG, "the node works after a start of the Head", |it| {
        it.works(3)
    });

    world.until(LONG, "the node is withdrawn", |it| {
        it.ask(Ask::Withdraw("lamp".into())) == done
    });
    let (before, lines) = (world.taken.len(), world.log().len());
    world.press();
    world.run(10 * SECOND);
    world.stop_head();
    world.run(LONG);
    let is_quiet = world.log()[lines..]
        .iter()
        .all(|it| !it.contains("happened"));
    assert!(is_quiet, "the Head listens to a withdrawn node");
    // For good. The keys are gone, and the Head has said nothing to the node that only the two of
    // them could understand.
    assert!(is_out(&world.want(3, Want::Read(TEMPERATURE))));
    let keys = world.head_disk(|disk| disk.files.keys().any(|name| name.starts_with("keys/")));
    assert!(!keys, "the keys of a withdrawn node are gone");
    // It answers as it answers every stranger: a handshake with an error, and whatever is protected
    // with a call.
    let (mut protected, mut calls, mut errors) = (0, 0, 0);
    for (to, datagram) in &world.taken[before..] {
        let read = Datagram::read(datagram).expect("both write what can be read");
        match to {
            Side::Head => protected += usize::from(is_protected(datagram)),
            Side::Node => {
                assert!(
                    !is_protected(datagram),
                    "the Head talks to a withdrawn node"
                );
                calls += usize::from(read.code.is_request());
                errors += usize::from(read.code == Code::BAD_REQUEST);
            }
        }
    }
    assert!(calls <= protected, "the Head calls a withdrawn node");
    assert!(errors > 0, "the Head does not refuse its handshakes");
    // Who it is, its realm, its session and one number.
    let kept: Vec<_> = world.node_disk().files.keys().collect();
    assert!(kept.len() <= 4, "the node keeps {kept:?}");
}

/// Runs this for every number below the count, on all processors. `NONA_ONLY` picks a single one.
fn all(count: usize, what: impl Fn(usize) + Sync) {
    if let Ok(only) = std::env::var("NONA_ONLY") {
        return what(only.parse().expect("a number"));
    }
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(1, usize::from) {
            scope.spawn(|| {
                loop {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    if number >= count {
                        return;
                    }
                    let done = catch_unwind(AssertUnwindSafe(|| what(number)));
                    if let Err(reason) = done {
                        eprintln!("that was number {number}");
                        next.store(count, Ordering::Relaxed); // the others need not go on
                        resume_unwind(reason);
                    }
                }
            });
        }
    });
}

/// How many writes the story takes at the Head and at the node.
fn writes() -> [usize; 2] {
    let mut world = World::new(2);
    story(&mut world);
    [
        world.head_disk(|disk| disk.writes),
        world.node_disk().writes,
    ]
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_power_can_fail_at_any_write() {
    let [of_head, of_node] = writes();
    // Every one costs a little of the flash. If there are more, somebody should know why.
    assert_eq!([of_head, of_node], [23, 17]);
    // Each of them, on either side. It has reached the disk or not. Or somebody has only killed the
    // program, and the power fails at one of its next writes.
    const KINDS: usize = 6;
    all(KINDS * (of_head + of_node), |number| {
        let (at, kind) = (number / KINDS, number % KINDS);
        let cuts = |at: usize| match kind {
            0 => BTreeMap::from([(at, Left::All)]),
            1 => BTreeMap::from([(at, Left::Nothing)]),
            _ => BTreeMap::from([(at, Left::ForNow), (at + kind - 1, Left::Nothing)]),
        };
        let mut disk = Disk::default();
        if at < of_head {
            disk.cuts = cuts(at);
        }
        let mut world = World::with_disk(2, disk);
        if at >= of_head {
            world.node_disk().cuts = cuts(at - of_head);
        }
        story(&mut world);
    });
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_storage_can_refuse_some_writes() {
    let [of_head, of_node] = writes();
    all(2 * (of_head + of_node), |number| {
        // One write, or three in a row. After a handshake the node waits longer and longer until
        // the next try.
        let (at, count) = (number / 2, if number % 2 == 0 { 1 } else { 3 });
        let mut disk = Disk::default();
        if at < of_head {
            disk.refuses = Some((at, count));
        }
        let mut world = World::with_disk(2, disk);
        if at >= of_head {
            world.node_disk().refuses = Some((at - of_head, count));
        }
        story(&mut world);
    });
}

/// What the Head says about a command, and what the board says about it.
#[derive(Debug, Default)]
struct Tally {
    done: usize,
    nothing: usize,
    unknown: usize,
    unknown_and_done: usize,
    /// The Head says that this was so because the node was just started again.
    restarted: usize,
}

const LONGEST_PAUSE: u64 = 100 * SECOND;

/// The computer of one of them sleeps for a while.
fn pauses(world: &mut World, random: &mut Random) {
    let side = *random.choose(&[Side::Head, Side::Node]);
    let time = random.below(LONGEST_PAUSE as usize) as u64;
    world.lets_stand_still(side, time);
}

/// A network that loses and repeats messages and holds them up, and both sides lose their power or
/// stand still now and then. Somebody toggles the relay again and again.
fn toggles(seed: u64) -> Tally {
    let mut random = Random::new(seed);
    let mut world = with_lamp(random.number());
    world.run(SECOND);
    // With the third firmware the same command has to prove that it is new.
    let firmware = *random.choose(&[1, 3]);
    if firmware == 3 {
        gets_the_button(&mut world);
    }

    world.trouble = Trouble {
        lost: *random.choose(&[0, 3, 5, 20]),
        twice: *random.choose(&[0, 4, 10]),
        slow: *random.choose(&[0, 300, 4_000]),
        way: 0,
    };
    let mut tally = Tally::default();
    for _ in 0..12 {
        let (before, hash) = (world.deeds(), world.hash(firmware));
        let client = world.begin(world.wish(hash, Want::Invoke(TOGGLE, vec![])));
        // One of them can lose its power at a bad moment, or stand still for a while.
        world.run(random.below(1_500) as u64);
        match random.below(6) {
            0 => world.stop_node(firmware),
            1 => world.stop_head(),
            2 => pauses(&mut world, &mut random),
            _ => {}
        }
        // Whatever is still under way arrives, or nobody wants it any more.
        world.run(2 * MINUTE + random.below(60_000) as u64);
        let deeds = world.deeds() - before;
        assert!(deeds <= 1, "an action was carried out {deeds} times");
        let said = world.heard(client);
        tally.restarted += usize::from(matches!(
            said.first(),
            Some(Reply::Outcome(
                Outcome::Nothing(Cause::Restarted) | Outcome::Unknown(Cause::Restarted)
            ))
        ));
        match said.first() {
            Some(Reply::Outcome(Outcome::Done(_))) => {
                assert_eq!(deeds, 1, "{said:?}");
                tally.done += 1;
            }
            Some(Reply::Outcome(Outcome::Nothing(_))) => {
                assert_eq!(deeds, 0, "{said:?}");
                tally.nothing += 1;
            }
            Some(Reply::Outcome(Outcome::Unknown(_))) => {
                // Then they also hear how the relay is, if somebody can say it.
                let relay = matches!(
                    said.get(1),
                    Some(Reply::State(RELAY, _) | Reply::NoState(RELAY, _))
                );
                assert!(relay || said.len() == 1, "{said:?}");
                tally.unknown += 1;
                tally.unknown_and_done += usize::from(deeds == 1);
            }
            // The Head has lost its power, and with it whoever waited for an answer.
            None => {}
            Some(other) => panic!("{other:?}"),
        }
    }
    // As soon as nothing goes wrong any more, everything works again.
    world.trouble = Trouble::default();
    world.until(20 * MINUTE, "the node works again", |it| it.works(firmware));
    tally
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_never_says_anything_wrong_about_a_command() {
    let total = Mutex::new(Tally::default());
    let first = setting("NONA_SEED", 100);
    all(setting("NONA_WORLDS", 80) as usize, |number| {
        let tally = toggles(first + number as u64);
        let mut total = total.lock().expect("nobody has failed");
        total.done += tally.done;
        total.nothing += tally.nothing;
        total.unknown += tally.unknown;
        total.unknown_and_done += tally.unknown_and_done;
        total.restarted += tally.restarted;
    });
    let total = total.into_inner().expect("nobody has failed");
    println!("{total:?}");
    // All of them have to occur, or nothing was tried here.
    let counts = [
        total.done,
        total.nothing,
        total.unknown,
        total.unknown_and_done,
        total.restarted,
    ];
    assert!(counts.iter().all(|&count| count > 0), "{total:?}");
}

/// Somebody switches the relay in one way or the other. Others look what the Head says about it
/// without asking the node, and somebody follows it. In some of these worlds two more want something
/// else all the time. Nothing else switches the relay, and it is off after each start of the node.
/// Returns how often the Head has said how it is, how often that it does not know, and how often it has
/// said nothing about it.
fn looks(seed: u64) -> [usize; 3] {
    let mut random = Random::new(seed);
    let mut world = with_lamp(random.number());
    world.run(SECOND);
    let firmware = *random.choose(&[1, 3]);
    if firmware == 3 {
        gets_the_button(&mut world);
    }
    world.trouble = Trouble {
        lost: *random.choose(&[0, 3, 5, 20]),
        twice: *random.choose(&[0, 4, 10]),
        slow: *random.choose(&[0, 0, 300, 4_000]),
        way: 0,
    };
    let count = if random.one_in(4) { 2 } else { 0 };
    // Or there would be too many requests for a test.
    world.trouble.way = if count > 0 { 100 } else { 1 };
    // The node is off for two seconds. What it has said before can still arrive so long after its start.
    let longest_way = world.trouble.way + world.trouble.slow as u64;
    let late = longest_way.saturating_sub(2 * SECOND);
    let mut crowd = Crowd::new(&mut world, firmware, count, |_| Want::Read(TEMPERATURE));
    let hash = world.hash(firmware);
    let [mut stated, mut unknown, mut nothing] = [0; 3];
    let mut started_at = world.now;
    // Who follows it, how many lines they had heard at the last look, and before which time none of
    // the last ones came.
    let (mut follower, mut lines, mut line_after) = (None, 0, 0);
    let mut looked_at = world.now;
    for _ in 0..25 {
        let want = match random.below(5) {
            0 => Want::Read(TEMPERATURE),
            1 => Want::Invoke(TOGGLE, vec![]),
            _ => switched(random.one_in(2)),
        };
        world.begin(world.wish(hash, want));
        let wanted_at = world.now;
        match random.below(20) {
            0 => {
                world.stop_node(firmware);
                started_at = world.now + 2 * SECOND;
            }
            1 => {
                world.stop_head();
                follower = None;
            }
            _ => {}
        }
        let pace = *random.choose(&[3, 300, 5_000]);
        for _ in 0..random.below(12) {
            crowd.run(&mut world, random.below(pace) as u64);
            if follower.is_none() && !world.ask(Ask::Nodes).is_empty() {
                follower = Some(follow(&mut world, RELAY));
                lines = 0;
            }
            if random.one_in(8) {
                // Others come in between.
                follow(&mut world, RELAY);
            }
            let heard = follower.map_or(vec![], |follower| world.heard(follower));
            if heard.len() != lines {
                (lines, line_after) = (heard.len(), looked_at);
            }
            looked_at = world.now;
            if let Some(Reply::State(_, State::Values(values, _))) = heard.last() {
                // A command goes out within ten seconds, and two seconds later they know that what
                // they have heard is old.
                let is_so = *values == [Owned::Truth(world.is_on())];
                let is_soon = world.now <= wanted_at + 12 * SECOND;
                let is_from_before = line_after <= started_at + late;
                assert!(is_so || is_soon || is_from_before, "{heard:?}");
            }
            match relay(&mut world) {
                Some(State::Values(values, age)) => {
                    let is_so = values == [Owned::Truth(world.is_on())];
                    // Otherwise the node must have lost its power since it has said that.
                    let is_from_before = world.now - age <= started_at + late;
                    assert!(is_so || is_from_before, "{values:?}, {age} ms ago");
                    stated += 1;
                }
                Some(_) => unknown += 1,
                None => nothing += 1,
            }
        }
    }
    // As soon as nothing goes wrong any more, the Head knows how it is right after a command. With the
    // third firmware the command goes out twice, because it has to prove that it is new. If the node has
    // asked something just before that, a beginning goes before the question of the Head: the descriptor
    // and everything that can be followed, the relay last. If the others go on, the Head waits before each of
    // its requests twenty times as long as each of them waits for the other one and for their own answer.
    let way = world.trouble.way;
    world.trouble = Trouble {
        way,
        ..Trouble::default()
    };
    world.until(20 * MINUTE, "the node works again", |it| it.works(firmware));
    let calm = world.taken.len();
    crowd.run(&mut world, MINUTE);
    for on in [true, true, false] {
        let client = world.begin(world.wish(hash, switched(on)));
        let is_third = u64::from(firmware == 3);
        let turn = if count > 0 { 4 + 20 * 2 } else { 1 };
        let requests = 1 + is_third + (3 + is_third) * turn;
        crowd.run(&mut world, requests * 2 * way);
        let done = Reply::Outcome(Outcome::Done(vec![]));
        assert_eq!(world.heard(client), [done, Reply::Done]);
        let state = relay(&mut world);
        let is_so =
            matches!(&state, Some(State::Values(values, _)) if *values == [Owned::Truth(on)]);
        assert!(is_so, "{state:?}, and it is {on}");
    }
    // Now the Head has nothing left to ask. One that begins anew again and again would have known all of
    // this in time as well. It may do that only if the node has asked something since the trouble was over.
    let after = world.taken.len();
    crowd.run(&mut world, MINUTE);
    let asks = |(to, datagram): &(Side, Vec<u8>)| *to == Side::Head && is_request(datagram);
    if !world.taken[calm..].iter().any(asks) {
        assert_eq!(questions(&world, after), 0, "the Head does not rest");
    }
    [stated, unknown, nothing]
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn the_head_never_states_what_was_before_a_command() {
    let total = Mutex::new([0; 3]);
    let first = setting("NONA_SEED", 100);
    all(setting("NONA_WORLDS", 80) as usize, |number| {
        let looks = looks(first + number as u64);
        let mut total = total.lock().expect("nobody has failed");
        *total = std::array::from_fn(|kind| total[kind] + looks[kind]);
    });
    let [stated, unknown, nothing] = total.into_inner().expect("nobody has failed");
    println!("{stated} times it said how it is, {unknown} times \"not known\", {nothing} nothing");
    assert!(stated > 1_000 && unknown > 100, "{stated} {unknown}");
}

/// Who loses its power.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Restart {
    Node,
    Head,
    Both,
}

/// The guide says how long people have to wait. After that the node answers again, and nobody has
/// done anything for that.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn after_a_restart_nobody_waits_long() {
    use Restart::{Both, Head, Node};
    let longest = Mutex::new([(Node, 0), (Head, 0), (Both, 0)]);
    let first = setting("NONA_SEED", 100);
    all(setting("NONA_WORLDS", 40) as usize, |number| {
        let mut random = Random::new(first + number as u64);
        let mut world = with_lamp(random.number());
        world.run(SECOND);
        let mut before = Both;
        for _ in 0..8 {
            // Nobody waits when everything is in order.
            let asked = world.now;
            assert!(world.works(1) && world.now - asked < 100);

            let who = *random.choose(&[Node, Head, Both]);
            // The node says where it is now, and the Head stores that at once. But the next time it
            // does so only after ten seconds.
            let is_soon = before == Node && who == Head && random.one_in(2);
            let pause = match is_soon {
                true => 0,
                false => 10 * SECOND + *random.choose(&[0, 5 * MINUTE]),
            };
            world.run(pause + random.below(5_000) as u64);
            before = who;
            if who != Head {
                world.stop_node(1);
            }
            if who != Node {
                world.stop_head();
            }
            let stopped = world.now;
            // The power is back after two seconds. From then on it takes a moment, a minute and a
            // half, or about 15 seconds, as the guide says.
            let limit = match who {
                Node => 4 * SECOND,
                Head => 92 * SECOND,
                Both => 18 * SECOND,
            };
            world.until(limit, &format!("a restart: {who:?}"), |it| it.works(1));
            let took = world.now - stopped;
            for (other, most) in longest.lock().expect("nobody has failed").iter_mut() {
                if *other == who {
                    *most = took.max(*most);
                }
            }
        }
    });
    println!("{longest:?}");
}

/// The computer of the Head has lost its address for a while, or its Wi-Fi was off. Both programs go on,
/// and nothing gets through. When it is back, whatever somebody asks for works again within ten seconds,
/// and mostly at once, however long that was. The two still have their session, unless the node has just
/// begun to make another one. What the node reports by itself can take much longer, and this does not
/// look at that. In a real network the computer also has to find the other one again, and there is
/// nothing like that here.
#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn after_an_outage_everything_goes_on() {
    const OUTAGES: [u64; 5] = [
        20 * SECOND,
        2 * MINUTE,
        10 * MINUTE,
        60 * MINUTE,
        480 * MINUTE,
    ];
    all(4 * OUTAGES.len(), |number| {
        let mut random = Random::new(number as u64);
        let mut world = with_lamp(random.number());
        world.run(MINUTE + random.below(60_000) as u64);
        world.loses = Some(Box::new(|_, _| true));
        world.run(OUTAGES[number % OUTAGES.len()] + random.below(30_000) as u64);
        assert!(!world.works(1), "nothing gets through");
        world.loses = None;
        // If the Head has just asked something itself, that ends first.
        world.until(10 * SECOND, "the network is back", |it| it.works(1));
    });
}

/// The first firmware goes, the third one comes, and the owner approves what it offers.
fn gets_the_button(world: &mut World) {
    world.stop_node(3);
    let (node, hash) = ("lamp".to_owned(), world.hash(3));
    world.until(5 * MINUTE, "the owner approves", |it| {
        let node = node.clone();
        it.ask(Ask::Approve { node, hash }) == [Reply::Done]
    });
    world.until(5 * MINUTE, "the node works", |it| it.works(3));
}

/// Somebody follows a node, and hears of every change. Returns how often the button was pressed,
/// and how often they have heard that it was.
fn follows(seed: u64, has_trouble: bool) -> (usize, usize) {
    let mut random = Random::new(seed);
    let mut world = with_lamp(random.number());
    world.run(SECOND);
    gets_the_button(&mut world);
    let follower = world.begin(Ask::Follow {
        node: "lamp".into(),
        number: None,
    });
    if has_trouble {
        world.trouble = Trouble {
            lost: *random.choose(&[0, 3, 5, 20]),
            twice: *random.choose(&[0, 4, 10]),
            slow: *random.choose(&[0, 300, 4_000]),
            way: 0,
        };
    }
    let (mut presses, mut starts) = (0, 0);
    for _ in 0..12 {
        match random.below(5) {
            0 | 1 => _ = world.want(3, Want::Invoke(TOGGLE, vec![])),
            2 if has_trouble && random.one_in(2) => {
                starts += 1;
                world.stop_node(3);
                world.run(3 * SECOND);
            }
            2 if has_trouble => {
                pauses(&mut world, &mut random);
                world.run(LONGEST_PAUSE);
            }
            _ => {
                world.press();
                presses += 1;
            }
        }
        world.run(200 + random.below(20_000) as u64);
    }
    // Without trouble they know it a moment later, and otherwise as soon as that is over.
    world.trouble = Trouble::default();
    world.run(if has_trouble { 5 * MINUTE } else { SECOND });
    let answer = world.want(3, Want::Read(RELAY));
    let Some(Reply::State(RELAY, State::Values(truth, 0))) = answer.first() else {
        panic!("{answer:?}");
    };
    let heard = world.heard(follower);
    let last = heard.iter().rev().find_map(|reply| match reply {
        Reply::State(RELAY, State::Values(values, _)) => Some(Ok(values)),
        Reply::NoState(RELAY, cause) => Some(Err(cause)),
        _ => None,
    });
    assert_eq!(last, Some(Ok(truth)), "{heard:?}");
    // The count goes up with every press, and it begins anew only when the node is started again.
    // So nobody hears of the same press twice.
    let counts = heard.iter().filter_map(|reply| match reply {
        Reply::State(BUTTON, State::Event { is_new, count, .. }) if *is_new => Some(count),
        _ => None,
    });
    let counts: Vec<_> = counts.collect();
    let begins = counts.windows(2).filter(|it| it[1] <= it[0]).count();
    assert!(begins <= starts, "{starts} starts, {heard:?}");
    (presses, counts.len())
}

#[test]
#[ignore = "needs the C core in build/firmware-core"]
fn who_follows_a_node_hears_of_every_change() {
    let total = Mutex::new((0, 0));
    let first = setting("NONA_SEED", 100);
    all(setting("NONA_WORLDS", 100) as usize, |number| {
        let has_trouble = number % 2 == 1;
        let (presses, heard) = follows(first + number as u64, has_trouble);
        if has_trouble {
            // Some of them get lost. But none is told twice.
            assert!(heard <= presses, "{heard} of {presses}");
            let mut total = total.lock().expect("nobody has failed");
            *total = (total.0 + presses, total.1 + heard);
        } else {
            assert_eq!(heard, presses);
        }
    });
    let (presses, heard) = total.into_inner().expect("nobody has failed");
    println!("{heard} of {presses}");
    assert!(heard > 0 && heard < presses);
}
