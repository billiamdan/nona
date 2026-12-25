// SPDX-License-Identifier: MIT OR Apache-2.0

//! The promises of the handshake with everything that can go wrong around it, and with the
//! conversations that come after it: many random worlds, and some with a story.
//! `src/every_order.rs` and `src/every_place.rs` have small ones, and all of them.
//!
//! `NONA_WORLDS` and `NONA_SEED` change how many there are and which.

mod world;

use std::collections::HashMap;

use nona_testkit::setting;
use world::{Other, World};

const MINUTE: u64 = 60_000;

#[test]
fn nobody_is_locked_out() {
    let seed = setting("NONA_SEED", 1);
    let mut counts: HashMap<&str, u32> = HashMap::new();
    for number in 0..setting("NONA_WORLDS", 1_000) {
        println!("world {number}"); // the last one if something is wrong
        let seed = seed.wrapping_mul(1 << 32).wrapping_add(number);
        let mut world = World::new(seed, 1 + (number % 4) as usize);
        world.run(80);
        world.come_to_rest();
        if number % 2 == 0 {
            // Even if nobody says anything, the Heads call every node from time to time.
            world.time_to_find_each_other(5 * 64 * MINUTE);
        }
        world.has_to_end_well();
        for (what, count) in world.counts {
            *counts.entry(what).or_default() += count;
        }
    }
    // A world where something no longer happens would not test it.
    for expected in [
        "a node loses its power",
        "a Head loses its power",
        "nobody has power",
        "a node sleeps",
        "a Head sleeps",
        "a node works late",
        "no way for hours",
        "a way takes long",
        "an owner is wrong",
        "a Head asks one thing after the other",
        "somebody else is quicker",
        "whoever was quicker refuses the rest",
        "somebody passes on everything",
        "a Head has another address",
        "two Heads exchange their addresses",
        "a node has another address",
        "a Head sends from another address",
        "another device answers",
        "another Head answers",
        "a node is added again",
        "a key is nearly used up",
        "a handshake begins",
        "a node has a session",
        "the write of a number fails",
        "the Head has a session",
        "the Head asks for a handshake",
        "an old key is erased",
        "a node has a question",
        "a question cannot be asked",
        "a node gets no answer",
        "the Head gets no answer",
        "a Head follows",
        "a node has news",
        "unexpected",
        "error",
        "unknown-handshake",
        "too-old",
        "malformed",
    ] {
        let count = counts.get(expected).copied().unwrap_or(0);
        assert!(count >= 20, "{expected}: {count} of {counts:#?}");
    }
}

/// Heads and their nodes that have done nothing but talk for some minutes.
fn at_peace(seed: u64) -> World {
    let mut world = World::at_peace(seed, 3);
    assert!(world.go_on(3 * MINUTE) > 80);
    assert!(world.is_in_step());
    world.counts.clear();
    world
}

/// Section 3.10: the node asks something, waits 15 seconds, and begins. It asks every two
/// seconds here, so it does not matter whether the Head knows where it is.
#[test]
fn a_head_that_was_restarted_has_its_nodes_back_soon() {
    for seed in 0..20 {
        for knows_addresses in [true, false] {
            let mut world = at_peace(seed);
            if !knows_addresses {
                world.forget_addresses();
            }
            world.start_head(0);
            world.go_on(20_000);
            assert!(world.go_on(4_000) > 0);
        }
    }
}

/// The same with nodes that say nothing by themselves. The Head calls them, if it knows where
/// they are.
#[test]
fn a_head_that_was_restarted_reaches_nodes_that_have_nothing_to_say() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.start_head(0);
        // They need 15 seconds, and the Head tries every ten.
        let time = world.time_to_reach_all();
        assert!(time <= 30_000, "{time}");
    }
}

/// Section 3.10: during the minute after a call that was wrong a node only remembers another
/// one. It must not miss that the Head has been restarted.
#[test]
fn a_forged_call_does_not_hide_a_restart() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.forge_calls();
        world.pass(world.time + 2_000);
        world.start_head(0);
        let time = world.time_to_reach_all();
        assert!(time <= 90_000, "{time}");
    }
}

/// Section 3.10: a forged call costs a question, once in a minute.
#[test]
fn forged_calls_change_nothing() {
    let mut world = at_peace(1);
    for _ in 0..600 {
        world.forge_calls();
        world.go_on(1_000);
    }
    assert!(!world.counts.contains_key("a handshake begins"));
    assert!(!world.counts.contains_key("a node gets no answer"));
}

/// Section 3.9: when half of the messages that a key can bear have been forged, there is
/// another key, and nothing is interrupted.
#[test]
fn forged_messages_do_not_interrupt_a_conversation() {
    let mut world = at_peace(1);
    world.forge_messages((1 << 13) - 1, false);
    world.go_on(10_000);
    assert!(!world.counts.contains_key("a handshake begins"));
    for round in 1..=5 {
        world.forge_messages(1 << 13, false);
        // The next handshake waits for the pace. Then the forged messages count from 0 again.
        assert!(world.go_on(2 * MINUTE) > 50);
        assert_eq!(world.counts["a handshake begins"], round);
    }
    assert!(!world.counts.contains_key("a node gets no answer"));
}

/// The same at the Head, which has to ask the node for it. Here something is open at that time,
/// and somebody is so quick that the whole key is used up before that ends.
#[test]
fn a_key_that_is_used_up_at_the_head_is_replaced() {
    for seed in 0..5 {
        let mut world = at_peace(seed);
        world.cut_off(true);
        world.ask_once();
        world.pass(world.time + 1_000);
        world.forge_messages(1 << 14, true);
        world.pass(world.time + 5_000);
        world.cut_off(false);
        assert!(!world.counts.contains_key("a handshake begins"));
        let time = world.time_to_find_each_other(3 * MINUTE);
        world.time_to_reach_all();
        assert_eq!(world.counts["a handshake begins"], 1, "after {time}");
    }
}

/// Section 3.7: another Head has the address that this one had before, and answers. After a
/// power cut that is nothing special, and here both have been restarted, too.
#[test]
fn two_heads_that_have_exchanged_their_addresses_reach_their_nodes() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.exchange_heads();
        (0..2).for_each(|head| world.start_head(head));
        let time = world.time_to_reach_all();
        assert!(time <= 3 * MINUTE, "{time}");
    }
}

/// Section 3.7: a computer with two networks can answer from another address than the one at which
/// it was asked. Its nodes have never heard of that one, and the Head does not know where they
/// are. So nothing else can help them.
#[test]
fn a_head_that_answers_from_another_address_gets_its_nodes() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.forget_addresses();
        world.send_from_elsewhere();
        world.begin_again();
        let time = world.time_to_find_each_other(MINUTE);
        assert!(time <= 4_000, "{time}");
    }
}

/// The same power cut, but now some other device has the address, a printer for example. It
/// answers everything in its own way, and the message still has to get to the other addresses.
/// A node with two Heads hears calls from two new ones, and may try the wrong one first.
///
/// If the other device is a Head as well, it answers message 1 at once. Then every address has
/// its turn, one handshake after the other: the old one, that of the wrong Head, the old one
/// again, and the right one.
///
/// All are back after two to three minutes on average, and the longest of 5,600 runs took five. If a
/// node did not forget the calls after a handshake, it would be a minute more.
#[test]
fn another_device_at_the_old_address_keeps_nobody_out() {
    for other in Other::ALL {
        let time = |seed| {
            let mut world = at_peace(seed);
            world.move_heads_away(other);
            (0..2).for_each(|head| world.start_head(head));
            let time = world.time_to_reach_all();
            assert!(time <= 6 * MINUTE, "{other:?}: {time}");
            time
        };
        let average = (0..20).map(time).sum::<u64>() / 20;
        assert!(average <= 225_000, "{other:?}: {average}");
    }
}

/// The same while a stranger calls every second from two other addresses.
#[test]
fn a_stranger_who_calls_does_not_hide_the_new_address_of_a_head() {
    for seed in 0..20 {
        for is_exchange in [true, false] {
            let mut world = at_peace(seed);
            match is_exchange {
                true => world.exchange_heads(),
                false => world.move_heads_away(Other::Nobody),
            }
            // The stranger has begun before the Heads.
            for _ in 0..5 {
                world.call_from_elsewhere();
                world.pass(world.time + 1_000);
            }
            (0..2).for_each(|head| world.start_head(head));
            let end = world.time + 25 * MINUTE;
            while world.time < end && !world.is_in_step() {
                world.call_from_elsewhere();
                world.pass(world.time + 1_000);
            }
            assert!(world.is_in_step());
        }
    }
}

/// Section 2.2: somebody passes on everything from an address of their own, and then goes away.
/// Nobody has stated an address. Both take that one for the address of the other, but they still
/// know the one before, also after a handshake or a loss of power.
#[test]
fn whoever_passes_on_everything_does_not_part_the_two() {
    for seed in 0..100 {
        let mut world = at_peace(seed);
        world.forget_what_was_stated();
        world.passed_on = Some((0, 0));
        if seed % 2 == 0 {
            world.lose_sessions();
        }
        world.time_to_find_each_other(MINUTE);
        assert!(world.go_on(2 * MINUTE) > 0);
        assert!(world.counts["a message is passed on"] >= 60);
        world.passed_on = None;
        match seed / 2 % 5 {
            0 => {}
            1 => world.start_all(),
            2 => world.lose_sessions(),
            // Only one of the two has anything in its storage about where the other one is.
            3 => {
                world.forget_addresses();
                world.lose_sessions();
            }
            _ => world.begin_again(),
        }
        // Both Heads of a node call it when they start, and the wrong one can be quicker.
        assert!(world.time_to_reach_all() <= 5 * MINUTE);
        assert!(world.go_on(MINUTE) > 0);
    }
}

/// Section 3.7: another Head has the old address and answers at once, and the way to the right one
/// takes seconds. So the other one is quicker every time.
#[test]
fn a_slow_head_is_found_although_another_one_is_quicker() {
    for seed in 0..10 {
        for more in [1_500, 5_000] {
            let mut world = at_peace(seed);
            world.move_heads_away(Other::IsAHead);
            world.slow_down(more);
            (0..2).for_each(|head| world.start_head(head));
            world.time_to_find_each_other(10 * MINUTE);
        }
    }
}

/// Section 3.9: all nodes lose their sessions at the same moment, their Heads have only two places
/// for handshakes, and the way to them is long. If the nodes went on in step with each other, they
/// would push each other out of these places every time. All are back after five minutes on average,
/// and three times in a thousand it takes more than twelve. If a call took the random part of the
/// pause away, it would be eight.
#[test]
fn the_nodes_of_a_crowded_head_do_not_stay_in_step() {
    let time = |seed| {
        let mut world = World::at_peace(seed, 4);
        world.go_on(3 * MINUTE);
        world.slow_down(5_000);
        world.is_crowded = true;
        (0..2).for_each(|head| world.start_head(head));
        world.time_to_find_each_other(30 * MINUTE)
    };
    let average = (0..40).map(time).sum::<u64>() / 40;
    assert!(average <= 410_000, "{average}");
}

/// Section 3.10: a night without the network, and both Heads have moved. They call at long
/// intervals by now, and both at the same time. A node has to note both addresses at once.
#[test]
fn after_a_night_without_the_network_all_are_back_soon() {
    for seed in 0..10 {
        let mut world = at_peace(seed);
        world.move_heads_away(Other::IsAHead);
        (0..2).for_each(|head| world.start_head(head));
        world.cut_off(true);
        world.pass(world.time + 8 * 60 * MINUTE + seed * 100_000);
        world.cut_off(false);
        // The next call comes within a quarter of an hour.
        world.time_to_find_each_other(24 * MINUTE);
    }
}

/// Section 3.9: somebody sees every message 1, answers it before the Head does, and calls every
/// minute. After that they say nothing more, or refuse message 3. So no handshake succeeds any more.
/// But the sessions work, and the nodes can use them, although half of the messages that a key can
/// bear have been forged, at the node or at the Head.
#[test]
fn nobody_can_mute_a_node_whose_session_works() {
    let cases = [
        (false, Other::Nobody),
        (false, Other::IsAHead),
        (true, Other::Nobody),
        (true, Other::IsAHead),
    ];
    for (is_worn_at_head, rest) in cases {
        let mut world = at_peace(1);
        world.is_watched = true;
        world.whoever_is_quicker(rest);
        world.forge_messages(1 << 13, is_worn_at_head);
        world.pass(world.time + 1_000);
        // At first the pauses are short.
        world.share_of_time_to_ask(20 * MINUTE);
        let share = world.share_of_time_to_ask(3 * 60 * MINUTE);
        assert!(share >= 95, "{share}");
        assert!(world.counts["somebody else is quicker"] >= 5);
        assert!(!world.counts.contains_key("a node gets no answer"));
        // As soon as that is over, one handshake is enough.
        world.is_watched = false;
        world.share_of_time_to_ask(100 * MINUTE);
        assert!(world.is_in_step());
    }
}

/// Section 3.9: the application of a Head asks one thing after the other and never leaves a gap.
/// The wish for another handshake has to get through all the same. What is open when the key is
/// replaced ends without an answer (section 2.10), and nothing else does.
#[test]
fn a_busy_head_gets_another_key_in_time() {
    let mut world = at_peace(1);
    world.is_eager(true);
    for round in 1..=3 {
        world.forge_messages(1 << 13, true);
        world.pass(world.time + 3 * MINUTE);
        assert_eq!(world.counts["the Head asks for a handshake"], round);
        assert_eq!(world.counts["a handshake begins"], round);
        assert!(world.counts["the Head gets no answer"] <= round);
        assert!(world.is_in_step());
    }
}

/// Section 1.3: for ten minutes the storage of the nodes takes no number. When those before are used
/// up, they can neither ask nor answer. But a number that could not be written goes there again
/// until it has worked. So they are back at once, and need no handshake.
#[test]
fn a_node_whose_storage_takes_no_number_is_back_when_it_does() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.no_numbers = true;
        world.go_on(10 * MINUTE);
        assert!(world.counts["the write of a number fails"] >= 100);
        assert_eq!(world.go_on(MINUTE), 0, "it has no number left");
        world.no_numbers = false;
        world.go_on(4_000);
        assert!(world.go_on(MINUTE) >= 28);
        assert!(!world.counts.contains_key("a handshake begins"));
    }
}

/// Section 3.10: the Head is away, and somebody else's Head has an address that the node knows. That
/// one answers message 1, refuses message 3, and calls when the node asks something under its
/// session. So there is no end to it, but there is a limit: one handshake for all addresses and one
/// for each, and then a quarter of an hour without any. A single refusal is enough for that. If it
/// counted like silence, there would be up to three times as many in the first hour. The numbers for
/// a day are those of ADR-0034, which also says why there are no fewer.
#[test]
fn a_node_without_its_head_begins_only_so_many_handshakes() {
    let limits = [(1, 8, 90), (2, 17, 230), (3, 22, 290), (6, 30, 420)];
    for (addresses, in_an_hour, in_a_day) in limits {
        let mut worlds = (0..).map(|seed| World::at_peace(seed, 1));
        let counts = worlds.find_map(|mut world| {
            world.go_on(3 * MINUTE);
            world.handshakes_without_the_head(addresses)
        });
        let [first, later] = counts.expect("a node with one Head");
        assert!(first <= in_an_hour, "{addresses}: {first} in an hour");
        assert!(
            later.abs_diff(in_a_day) <= 8,
            "{addresses}: {later} in a day"
        );
    }
}

/// Without a restart nobody notices anything until somebody speaks. A node that reports
/// something gets no answer, and its Head hears nothing. At last the Head calls.
#[test]
fn a_head_that_has_moved_calls_after_a_while() {
    for seed in 0..5 {
        let mut world = at_peace(seed);
        world.exchange_heads();
        world.go_on(70 * MINUTE);
        assert!(world.go_on(MINUTE) > 0);
    }
}

/// Sections 2.3 and 3.10: what a node says under a session that is not there gets a call and no
/// reset. Otherwise a node that only has news would take that for the end of it.
#[test]
fn news_under_a_forgotten_session_brings_the_two_together() {
    for seed in 0..20 {
        let mut world = at_peace(seed);
        world.follow();
        world.forget_addresses();
        world.start_head(0);
        world.pass(world.time + 10 * MINUTE);
        assert!(!world.counts.contains_key("a handshake begins"));
        world.tell();
        world.pass(world.time + 30_000);
        assert_eq!(world.counts["a handshake begins"], 1);
    }
}

/// Section 2.7: whoever does not follow any more sends a reset for the next news. That costs
/// nothing else.
#[test]
fn a_forgotten_follow_costs_no_handshake() {
    let mut world = at_peace(1);
    world.follow();
    world.forget_follow();
    world.tell();
    world.pass(world.time + 3 * MINUTE);
    assert!(!world.counts.contains_key("a handshake begins"));
    assert!(world.is_in_step());
}
