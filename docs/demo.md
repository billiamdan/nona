# The demo of Phase 0

On one computer you see a small Nona realm at work: a Head, a simulated node, and you as the owner. It takes about ten minutes. You read a temperature, switch a relay, look at the traffic, play an attacker, pull the plug on both programs, give the node other firmware, and throw it out of the realm in the end. CI plays nearly the same, as [a test](../crates/nona-cli/tests/demo.rs).

**No realm that is to last may begin like this.** The root key of the realm lies in a file here, and the node joins through a pipe between two programs. Both are stand-ins ([ADR-0047](decisions/0047-the-simulated-node-joins-through-a-pipe.md), [open question 1](open-questions.md#for-the-owner-to-decide)).

## Before you begin

You need macOS or Linux, [Rust](https://rustup.rs), a C compiler and CMake, and Python 3.9 or later for the attacker. The first build needs the internet. It downloads the version of Rust that is pinned here, if you do not have it, and the cryptographic libraries.

```bash
cargo build
```

```bash
cmake -S firmware/core -B build/firmware-core && cmake --build build/firmware-core
```

Now open three terminals in the folder of the repository. In each of them, say where the realm is and where the programs are:

```bash
export NONA_FOLDER="$HOME/nona-demo" PATH="$PWD/target/debug:$PWD/build/firmware-core:$PATH"
```

## A realm with one node

**Terminal 1** is the Head. It runs until you stop it.

```bash
nonad
```

**Terminal 3** is for you. Make the realm. The Head shows its ID in terminal 1, and you compare the two.

```bash
nona init
```

Admit the node. You see its ID and what it offers, and agree.

```bash
nona admit lamp --tag kitchen simulated-node "$NONA_FOLDER/lamp" --admit
```

**Terminal 2** is the node.

```bash
simulated-node "$NONA_FOLDER/lamp"
```

It says `a new session with the Head`. From now on the two share a key that nobody else has.

## Read and switch

In terminal 3:

```bash
nona read lamp temperature
```

```bash
nona invoke lamp toggle
```

The node says `the relay is ON`. You can also say what you want it to be:

```bash
nona write lamp switch off
```

This shows what the node offers, and how it is:

```bash
nona show lamp
```

And this shows what changes, until you press Ctrl-C:

```bash
nona follow lamp
```

## Look at the traffic

Everything between the Head and the node goes over the loopback interface of your computer. Open a fourth terminal in the folder of the repository, and look at it. On Linux the interface is called `lo` and not `lo0`. If your Head has another port, put that in here.

```bash
sudo tcpdump -i lo0 -X udp port 5683
```

Read the temperature again while this runs. You see that there are messages, how long they are and when they come. You do not see what they say. The only words that you can find are about the way in which the two agree on a new key: `.well-known` and `edhoc`, and `refused` if you have thrown the node out and it goes on trying.

## Play the attacker

Somebody in a network can record everything that goes through it, look for keys and commands in the recording, and send all of it again. A small program in Python, [attacker.py](../attacker/attacker.py), does the same here. What it does not do stands at its top.

If your Head has another port than 5683, all three lines here need it: the first one behind `udp port`, the second one with `--port 5700`, for example, and the third one behind `--head`.

First make a recording. Press Ctrl-C in the fourth terminal, and say this there. On Linux take `lo` again, and add `-Z root` if it may not write the file.

```bash
sudo tcpdump -i lo0 -U -w recording.pcap udp port 5683
```

Switch the relay a few times in terminal 3:

```bash
nona invoke lamp toggle
```

Wait two seconds, because tcpdump does not write everything at once, and press Ctrl-C in the fourth terminal. Stay there, and look for the name and the tag of the node in the recording, and for any eight bytes in a row of the files of your realm, which hold all keys:

```bash
python3 attacker/attacker.py search recording.pcap lamp kitchen --pieces-of "$HOME/nona-demo"
```

Nothing of it can be read in the recording. In open datagrams, which the program makes for comparison, it finds all of it.

Then send everything again, to the Head and to the node. Before that, type `count` in terminal 2 and press Enter: the node says how many datagrams have arrived so far. Terminal 2 also shows the address of the node, behind `ready at`. Put that in here behind `--node`:

```bash
python3 attacker/attacker.py replay recording.pcap --head 127.0.0.1:5683 --node 127.0.0.1:61234
```

This sends all of it in order, backwards, mixed, and with changed bits. In the end it says how many datagrams went to the node. Type `count` again: at least so many more have arrived. If not, the port behind `--node` was not that of your node. But the relay has not switched, and `nona log` shows no new command.

Now stop the node, start it again, and send everything to its new port right away. Nothing switches then, either.

## Pull the plug

Press Ctrl-C in terminal 2, and start the node again with the same line. You can read its temperature again a moment later, because both still have their key.

Then press Ctrl-C in terminal 1, and start `nonad` again. The Head keeps no session, so the two have to agree on a new key. The node does that by itself. **This can take a minute and a half,** because a node does not begin a second handshake sooner. Until then `nona` tells you that there is no session.

If you stop both and start both again, it takes about 15 seconds.

## Other firmware

Stop the node, and start it with other firmware that offers the same. After ten seconds everything works as before, and `nona log` has a line about it.

```bash
simulated-node "$NONA_FOLDER/lamp" --firmware 2
```

Now wait ten seconds, stop it once more, and give it firmware that offers something else:

```bash
simulated-node "$NONA_FOLDER/lamp" --firmware 3
```

After ten seconds the Head sets the node aside. If the node was off for a while before that, it can take up to a minute. Nobody can do anything with the node until you have looked at what is different and have approved that:

```bash
nona nodes
```

```bash
nona approve lamp
```

The Head looks at the node once more after that, which again takes up to ten seconds. This firmware has a button. Follow it in terminal 3, type `press` or `long` in terminal 2, and press Enter there.

```bash
nona follow lamp button
```

## At an address in your network

So far only programs on your computer could reach the Head. A real node comes over the Wi-Fi, so the Head needs an address there. This shows the one that a Mac has in its Wi-Fi. If it shows nothing, take `en1`. On Linux `ip -4 address` shows all:

```bash
ipconfig getifaddr en0
```

Leave the node running, press Ctrl-C in terminal 1, and start the Head there. Put your address in the place of 192.0.2.7:

```bash
nonad --address 192.0.2.7
```

Now it listens at this address and at no other one. It calls the node from there, and after a minute and a half at most the two work together again. The node is still on your computer, so nothing goes through the air. It works with the node on a second Mac as well. Somebody tried that on 2 January 2027, and [ADR-0056](decisions/0056-a-head-listens-at-one-stated-address.md) says what came out.

If you also start the node again before the two have found each other, it has another port. Then neither of them knows where the other one is. Start the node like this then, again with your address in the place of 192.0.2.7:

```bash
simulated-node "$NONA_FOLDER/lamp" --firmware 3 --head 192.0.2.7:5683
```

If the address goes away, because the Wi-Fi is off, for example, `nonad` says so, and it says when it is back. What you ask for works again then, mostly at once. But if the node is on another computer and you ask while the network is only just coming back, it can take more than half a minute: macOS does not look for another computer again for twenty seconds after it has found nobody there. And if nobody asks for anything, it can take a quarter of an hour until the Head hears again what the node reports by itself. A `nona read` ends that. If your computer gets another address, start `nonad` again with that.

**From now on everybody in your network can send something to the Head.** The [threat model](threat-model.md#1-a-hostile-device-on-the-lan) says what they can do and what they cannot. Without `--address` only your computer reaches it again.

## Throw it out

```bash
nona withdraw lamp
```

```bash
nona read lamp temperature
```

The request fails, and so does every other one from now on, also after a restart of the Head. The log shows what the Head has decided, and what has come of it:

```bash
nona log 50
```

## Afterwards

Stop the programs with Ctrl-C, and erase the realm and the recording:

```bash
rm -r "$HOME/nona-demo"
```

```bash
rm -f recording.pcap
```

## If something does not work

| What you see | What it means |
|---|---|
| `nonad does not run for the realm in …` | Terminal 1 has no Head, or this terminal does not know the folder. Say the line with `export` again |
| `the UDP port 5683: Address already in use` | Another program has the port. Start the Head with `nonad --port 5700`, each time, and before you admit the node |
| `this computer does not have the address …` | You have mistyped it, or the computer has another one by now. The line says how to find the right one |
| `cannot send to …: No route to host` | This comes only with a node that is not on your computer. It is off, or your network has only just come back, or macOS does not let the Head into it. Wait a minute, and ask your nodes something. If none of them answers, open System Settings > Privacy & Security > Local Network, and switch on the app in which `nonad` runs |
| `the node has ended` when you admit it | The line above that says why. If the node belongs to a realm already and you want to begin again with it, throw it out with `nona withdraw lamp` and erase its folder: `rm -r "$NONA_FOLDER/lamp"`. Then it is another node for the Head, and you can admit it |
| `nothing waits for an approval there` | The Head has not looked at the new firmware yet. Wait ten seconds, or up to a minute if the node was off for a while |
| `the node has other firmware by now` | The same. Wait ten seconds |
| `this node is set aside until it shows what you have approved` | The Head looks at it once more after your approval. Wait ten seconds |
| The second build line fails with something about `asan` | Your compiler has no AddressSanitizer. Add `-DNONA_SANITIZE=OFF` to `cmake -S firmware/core -B build/firmware-core` |
| `not known. The Head has not heard how it is since the last command` | After every command the Head asks the node how things are, and it has no answer yet. Look again a moment later. If it stays like that, the node does not run in terminal 2 |
| `the node has not answered in time` | The node does not run in terminal 2. If you wanted it to do something, look at the relay before you try again |
| `the Head has no session with the node` | The Head was just started again. Wait up to a minute and a half. Or the node has not run since the Head was started. If the Head is somewhere else now than when you admitted the node, start the node with `--head` and the address and port that `nonad` shows, such as `--head 127.0.0.1:5700` |
