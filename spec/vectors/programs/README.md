# The programs that make the test vectors

They write the files in the [folder above](../README.md). They are a third version of the rules in the specification, next to the Rust and the C side, and they share no code with either. Nothing here runs on a node. The reasons for keeping them, and in this form, are in [ADR-0039](../../../docs/decisions/0039-the-programs-behind-the-test-vectors.md).

```bash
python3 spec/vectors/programs/make.py
```

writes all files, and

```bash
python3 spec/vectors/programs/make.py --check
```

writes nothing. It compares every file with what its program makes, to the last byte, and exits with 1 if one is different. CI does that with every change. Both take the names of files, if not all of them are meant. They need Python 3.9 or later and nothing else, and about fifteen seconds.

## What is where

| Folder or file | What it holds |
|---|---|
| [make.py](make.py) | The entry point, with a table of the files and their programs |
| [cases/](cases/) | One module for each file: what is asked, and what has to come out. Next to them are the parts that several of them use |
| [model/](model/) | The rules of the chapters, one module for each subject. A comment such as `# 4` behind a refusal is the number of the check in the chapter's table |
| [published/](published/README.md) | Test cases by other people, each with its source and its licence |
| [check_cddl.py](check_cddl.py) | Makes no vectors. It asks the CDDL tool of the author of CDDL whether the CDDL files of chapters 1, 3, 4 and 5 allow what the model allows. This one and the next one need something from elsewhere, so they run by hand. The [quality page](../../../docs/quality-bar.md#the-programs-behind-the-vectors) says when somebody has done that, and what came out |
| [check_cose.py](check_cose.py) | Makes no vectors. It lets two COSE libraries of other people open the sealed admissions of chapter 5 |

The model is there to be read next to the chapter. It is slow, it takes its random numbers from whoever calls it, and nobody has looked at how long it takes for which key. It has AES, AES-CCM and P-256 of its own, and with P-256 the key exchange and the signatures, because the standard library of Python has none of them. **None of this may ever protect anything.**

It has what the vectors ask about, and not every rule of the chapters. Among those that are missing are: what a node stores of the credentials of Heads, and how a Head is withdrawn (sections 4.3 and 5 of chapter 1), what a node does if its library fails while it protects a challenge (section 2.6 of chapter 2), what it answers to a request with a wrong Block1 option (2.8), the form of the request in which a Head asks for a handshake (3.9), when a Head begins anew with a node (section 1.3 of chapter 3), and three things of chapter 5: in which steps a node stores an admission (section 3.3), what the computer tells the owner about a node that has joined (4), and in which steps a node is reset (5.2). A [model in Rust](../../../crates/nona-credential/tests/joining.rs) tries these three in every order of events.

## How a case comes about

1. A module in `cases` asks something and states what has to come out.
2. The model works out the answer from the rules.
3. If the two differ, the program stops and shows both. One of them is wrong, and the chapter says which one.

**What is stated is what a person can work out:** every refusal, every value and every accepted content, and in the stories every time, address, message ID and token, and the options of a datagram where they matter. In the stories about the handshake a `Witness` in [cases/handshake.py](cases/handshake.py) states the header and the options of each one. What a reader learns from an accepted credential is stated with the names of the key pairs in [cases/forged.py](cases/forged.py).

**What comes from the model alone** are the bytes that a cipher, a hash, a key exchange or a signature makes, and often also what stands in front of them in the same message, such as its code and its OSCORE option. The published cases speak for these, and after that Rust and C have to come to the same bytes. And in 37 cases it is chance whether random bytes are a key, or whether a garbled message still has the right form. There the model decides alone, too.

**No answer of an implementation goes into a file.** Whoever fills in what one side says only tests the other side against it, and both can be wrong. Before the programs came here, the protected bytes of `02-transport.txt` and of two stories in `02-oscore.txt` came from the C side, and in 122 cases the whole answer. The model has worked out all of them since, and they were right.

**The model follows the chapter, and not the two sides.** In one place it says something else than both of them, and in another one the chapter leaves something open. The [quality page](../../../docs/quality-bar.md#the-programs-behind-the-vectors) names both.

## When a rule changes

1. Change the chapter.
2. Change the model and the cases, and run `make.py`.
3. **Look at every story around that rule once more,** also if the program does not stop at it. A story that shows a limit has a case on each side of it. If only the numbers are corrected at which the program stops, the story may fit other limits as well, and then it shows nothing any more. Its title and its comments may be wrong, too, and no program notices that.
4. Read what `git diff spec/vectors` shows. Every changed line needs a reason in the chapter.
5. Change the two implementations until they pass.

**A new story goes to the end of its file, or gets random bytes of its own.** The random bytes come from a generator with a fixed seed, in the order in which the stories ask for them. A new story in the middle would change those of all the stories after it. `with RANDOM.bytes_of_its_own("some words"):` around it prevents that ([cases/chance.py](cases/chance.py)).

If `--check` fails after a new version of Python and not after a change, look at these bytes first. Python promises the same numbers for one of its functions only. From 3.9 to 3.15 they were all the same.

## A new file

1. Write a module in `cases` with a function `make()` that returns the whole text. [cases/blocks.py](cases/blocks.py) is a small example, and [cases/vector_file.py](cases/vector_file.py) does the writing and the counting.
2. Put the rules that it needs into `model`.
3. Add the file and its module to the table in `make.py`. Without that nobody runs the module. Once the file is there, `--check` fails as long as the table does not have it.
4. Describe the file and its notation in the [README of the vectors](../README.md).
