# ADR-0056: A Head listens at the one address that its owner has stated

**Status:** Proposed · **Date:** 2027-01-02 · **Decided by:** the assistant, for the owner's review

In Phase 0 only programs on the same computer could reach `nonad`. The first real node comes over the Wi-Fi, so the Head needs an address in a network. This record says which one, what happens if it is wrong or goes away, and what plays the attacker in that network.

## Context

- **The Head has to listen only at the address that the owner has stated.** That is one of the conditions before a real key lies on a device ([ADR-0050](0050-the-first-real-node.md)).
- **A program can be wrong about the address of its computer.** If there is a tunnel, for a VPN for example, the system can name the address of that, and no node reaches the Head there.
- **Two rules of [chapter 2](../../spec/02-session.md) are up to the program around the protocol:** what was sent to a multicast or a broadcast address does not count (section 2.2), and an answer leaves from where the question has arrived (section 3.7). A socket at 0.0.0.0, which stands for all addresses of a computer, gets whatever comes to any of them. And the standard library of Rust does not say where a datagram was sent to.
- **The broadcast address of a network looks like any other one,** and macOS and Linux both let a program listen there.
- **On macOS an app needs a permission for the local network.** Without it the first message of a node arrives, and the answer does not go out. The system says "No route to host" then, and it says the same about a node that is switched off.

## Decision

1. **`nonad --address ADDRESS` listens at exactly this address.** Without it that is 127.0.0.1, which no other computer can reach. It never looks for an address by itself. It has to be one of IPv4, because Nona's ports know nothing else yet.
2. **An address that stands for many is refused, with a reason:** 0.0.0.0, 255.255.255.255 and the multicast addresses by their numbers. The broadcast address of a network shows itself in another way: nobody can send anything from there, not even to there. So `nonad` tries that.
3. **If the computer does not have the address, `nonad` ends and says how to find the right one.** If the address goes away later, `nonad` goes on running, and says so within a few seconds. When the address is back, it says that, too. What somebody asks for works again then, mostly at once. But if the Head looks for a node while the network is only just coming back and finds nobody, macOS does not look for that one again for twenty seconds. And if nobody asks for anything, it can take a quarter of an hour until the Head hears again what its nodes report by themselves, because it calls them less and less often ([chapter 2](../../spec/02-session.md), section 3.10). If the computer has another one by then, its owner starts `nonad` again with that ([open question 80](../open-questions.md#to-find-out)).
4. **A datagram does not count if its sender cannot be a single computer:** 0.0.0.0, 255.255.255.255, a multicast address, or the port 0. No single node can be there. The broadcast address of a network cannot be told from others here, but the system lets nobody answer to that one by mistake.
5. **If something cannot be sent, `nonad` says so once an hour for each kind of failure,** in the terminal and in the log. On macOS it names the permission as a possible reason, and the switch for it. If it said that each time, a node that is off could fill the log. If it said it only once, somebody who forges senders could use that up. **And it does not wait until something can go out.** If nobody answers at an address, Linux keeps the datagrams for it for some seconds. Once it has a few hundred of them, sending waits. So somebody who forges senders could stop the one thread that decides everything. `nonad` waits a few milliseconds at most then, and drops whatever else goes out in the next 50. So it does not stand still. But it cannot reach its nodes as long as that goes on ([open question 81](../open-questions.md#to-find-out)).
6. **A new node gets this address when it is admitted,** and not only a port. `nona admit` shows it.
7. **The simulated node listens and sends by the same rules.** `--address` says where it is itself, and `--head ADDRESS:PORT` where its Head is now. It sends nothing to an address that stands for many.
8. **The program that plays the attacker is a single file in Python, [attacker/attacker.py](../../attacker/attacker.py).** It needs nothing but Python, so it can be copied to a computer that has nothing of Nona. It reads a recording of tcpdump, or makes one by itself as a relay between the two. It looks for words and keys in it, and it sends all of it again in four ways: in order, backwards, mixed, and with changed bits. CI plays it against `nonad` and the simulated node. What it does not do stands at its top: it holds nothing back, makes up no message, and poses as nobody.

## Alternatives considered

| Option | Why not |
|---|---|
| `nonad` finds its address by itself | With a tunnel it finds the wrong one. And if there are two networks, only the owner knows which one is meant |
| It listens at 0.0.0.0 | Then it is open in every network that the computer ever joins, and it cannot keep the two rules of chapter 2 without `unsafe` code or another package |
| The name of an interface, such as `en0`, in place of an address | It would survive another address. To find the address of an interface takes `unsafe` code or another package. It can come with question 80 |
| Several addresses at the same time | Nobody has nodes in two networks yet. It can be added |
| If the address is not there at the start, wait for it | Whoever has mistyped it would wait for good |
| End as soon as the address goes away | Then somebody has to start `nonad` again after every short loss of the Wi-Fi |
| The attacker in Rust, as a part of the tests | The second computer of the exit demo would have to build it |
| A ready-made tool for network packets | It is one more package on the second computer, and most of them need the rights of an administrator |

## Consequences

- **Whoever is in the same network can send something to the Head now.** That is the first attacker of the [threat model](../threat-model.md#1-a-hostile-device-on-the-lan). From the internet nobody gets to it, as long as the router lets nobody in.
- **One address is not one network.** macOS and Linux can take what is for this address from another network of the computer as well, such as a VPN or a cable, if somebody there knows the address. Only a firewall rule for that network keeps them out. The protocol does not rely on it.
- **If the computer gets another address, somebody has to start `nonad` again.** Then the Head calls its nodes where they were last. One that has run on is back after a minute and a half at most. One that has got another address as well, for example from a new router, does not find its Head any more. So far only the simulated node can be told where that is, with `--head` ([open question 80](../open-questions.md#to-find-out)). Most home routers can be told to give a computer the same address each time.
- **A node that is admitted while the Head listens at 127.0.0.1 looks for it there,** and that is its own computer. So whoever admits a real node has to start `nonad` with an address before.
- **A node that moves to another computer with its folder keeps the address of its Head.** But it must not run in two places. Two programs with one session would use the same numbers ([chapter 2](../../spec/02-session.md), section 1.3).
- **Tried on 2 January 2027 with two Macs in one Wi-Fi,** the Head on one and the simulated node on the other. The node had its session 0.03 seconds after its first message, and a command took 0.04 to 0.17 seconds. The attacker had its recording from the Mac of the Head. It sent 712 copies to the Head and 712 to the node, and nothing happened.
- **Then somebody switched the Wi-Fi of the Head off and on again.** `nonad` was without its address for about 70 seconds, said so, and went on with the same socket. Nobody had asked this node for anything meanwhile, and it came back by itself 7 seconds after the address. In the same outage somebody asked another node all the time, a StickS3 with a first version of its firmware, which was not in the repository yet. That one could be reached only 35 seconds after the address was back, probably because macOS had looked for it too early. So it could make things worse if a Head asked every node as soon as its address is back ([open question 80](../open-questions.md#to-find-out)).
- **Not tried yet:** a Mac that has not given the permission, and two computers with Linux. What stands here about the permission rests on reports.

## Revisit when

Nodes are in two networks, a realm is to last ([open question 80](../open-questions.md#to-find-out)), or a port knows IPv6.

Evidence: [address.rs](../../crates/nona-head/tests/address.rs), [network.rs](../../crates/nona-head/src/network.rs) and [demo.rs](../../crates/nona-cli/tests/demo.rs). Apple's [technote TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy) about the permission, and [two](https://developer.apple.com/forums/thread/765285) [reports](https://developer.apple.com/forums/thread/776552) about the error. For Linux the sources of version 6.12, [af_inet.c](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/af_inet.c) and [udp.c](https://github.com/torvalds/linux/blob/v6.12/net/ipv4/udp.c). For the twenty seconds the sources of macOS 26, [in_arp.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_arp.c) (`arpt_down`), and the same number in the setting `net.link.ether.inet.host_down_time` of the Mac in the trial, which had macOS 27.
