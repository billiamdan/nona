# ADR-0039: The programs behind the test vectors are in the repository, as a third version of the rules

**Status:** Accepted (point 5), Proposed (the rest) · **Date:** 2026-12-26 · **Decided by:** the owner confirmed point 5 ("Keep them"); the rest is proposed by the assistant and awaits the owner's review

**Point 5 narrows an accepted decision.** [ADR-0026](0026-own-protocol-libraries.md) says that ciphers and P-256 are "borrowed, always". Here they are written once more, for programs that protect nothing. The owner confirmed this exception on 26 December 2026, for this folder only, and ADR-0026 has a note about it.

> **Note, 26 December 2026.** The three files of [chapter 1](../../spec/01-credentials.md) have joined the nine that this record speaks of, and with them the signatures on P-256 that point 5 allows. The published cases of Wycheproof, of the COSE working group and of RFC 6979 show that their results are right. Only the Rust side makes signatures as well, and it comes to the same bytes. The C side checks them. The ciphers and P-256 take about 300 lines now, and all programs together 15,200.

## Context

The nine files in [spec/vectors](../../spec/vectors/README.md) decide what the Rust and the C side have to do ([ADR-0015](0015-rust-head-c-firmware.md)). Separate Python programs had computed most of them. But these programs were in temporary folders and not in the repository:

- **Nobody else could repeat how the files came about.** The files had to be believed.
- **Whoever changes a rule needs the programs,** for example for the post-quantum profile in step 7 of the [session layer](../roadmap.md#building-the-session-layer). One change can alter thousands of lines, and nobody writes those by hand.
- **The programs and the files had already drifted apart.** When all of them were run again on 26 December 2026, six files came out as they are and three did not. In `00-encoding.txt` two cases were missing, and somebody had added them by hand. In `02-oscore.txt` and `02-transport.txt` the answers of the C side had been filled in: protected bytes, and in 122 cases the whole answer. A program that does that is no third opinion. Nothing was wrong with these answers, but nobody could have known.

## Decision

1. **The programs are part of the specification.** They are in [spec/vectors/programs](../../spec/vectors/programs/README.md), with one entry point. `make.py` writes the files, and `make.py --check` compares them to the last byte. CI does that with every change. A file without a program fails the check, too.
2. **They are a third version of the rules.** They share no code with the Rust or the C side, and no answer of either goes into a file. There is no exception to that any more. Where the model and both sides differ, the chapter decides, and not the majority.
3. **A case states what has to come out, and the model works it out from the rules.** Both have to agree. Only bytes come from the model alone, above all those that nobody can work out by hand, and the few results that are up to chance.
4. **They need Python 3.9 and nothing else.** So everybody can run them, and CI installs nothing for them.
5. **AES, AES-CCM and P-256 are written once more here,** in about 200 lines, because the standard library of Python has none of them. The signatures on P-256 (ECDSA) that the chapter on credentials needs may join them, which makes about 300 lines in all. The rule in ADR-0026 is there because nothing written here would match libraries that many people use and have looked at. This code does not match them either, and it does not have to. It protects nothing, every key in it is published, and nothing outside this folder may use it. The published cases of the RFCs, of NIST and of Wycheproof show that its results are right, and the borrowed libraries of both sides have to come to the same bytes. For the signatures, published cases have to show it as well.
6. **Test cases by other people come with their source and their licence,** and only those that are used.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep only the files | Nobody could change them any more, or say why a line is as it is |
| Take the programs as they were | About 11,600 lines with several versions of the same rules, paths of one computer, two packages to install, and answers of the C side in them |
| The packages `cryptography` and `cbor2` | Both have a permissive licence, and they would save about 300 lines. But then CI and everybody else would have to install them in a fixed version. And `cbor2` accepts more than Nona's strict form, so that rule would be needed all the same. `cryptography` alone, for the ciphers, was the other choice for point 5, and the owner decided against it |
| Let one of the two sides write the files | It would be the reference then, and what it misreads would be right. ADR-0015 rules that out |
| Read the questions from the files and only compute the answers | Far shorter. But then a file would be its own source, a changed question would not be noticed, and nobody could see what was stated and what was computed |

## Consequences

- **A change of a rule has one more place.** That is what it is for: whoever writes a rule a third time from the text finds out whether the text says enough.
- **It finds only what somebody looks for.** The same assistant wrote all three versions, and it knew both sides when it wrote the model. In five places the model did what both sides did, although the chapter said something else or nothing, and only a second reader noticed ([quality bar](../quality-bar.md#the-programs-behind-the-vectors)).
- **It shows what the vectors do not ask.** Whoever changes a rule in the model on purpose sees whether a vector notices. 37 rules of chapter 2 came out that no vector pinned, and two of chapter 1. All but one have vectors since ([quality bar](../quality-bar.md#the-programs-behind-the-vectors)).
- **There are nearly 16,000 lines of Python to look after,** about 700 of them for the rules that had no vector before. Three quarters of them all are the cases, which are about as many as the lines in the files.
- **A new story goes to the end of its file,** or gets random bytes of its own. The [README of the programs](../../spec/vectors/programs/README.md) says why.
- **A new version of Python may bring other random numbers.** Then the check fails, although nothing is wrong. That has not happened from 3.9 to 3.15.
- **The programs that plant faults are still outside,** and so are those that compare the model with the C side. What the [quality bar](../quality-bar.md) says about both cannot be repeated by others yet.

## Revisit when

Somebody else writes an implementation that can take the place of the third version. Or the check takes longer than two minutes. Or a chapter needs an algorithm that is too long to write once more here, such as the signatures of ML-DSA. Then a package may be the better way.

Evidence: the comparison of the old and the new programs with the files, described in the [quality bar](../quality-bar.md#the-programs-behind-the-vectors).
