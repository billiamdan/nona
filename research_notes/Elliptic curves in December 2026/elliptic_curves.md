# What is known about elliptic curves of 256 bits, and what that means for Nona

**Date:** 27 December 2026. Evidence for [ADR-0049](../../docs/decisions/0049-nothing-rests-on-an-elliptic-curve-alone.md). The sources were read on that day in their original text, unless a line says otherwise. The assistant that wrote this is made by Anthropic, one of the two companies below. It knows nothing about their findings beyond what is linked here.

## In short

- **Nobody has shown in public that a private key on P-256 can be computed.** Two companies say that they have found weaknesses in cryptography that is in wide use. Neither they nor any agency says in which.
- **The signs point to elliptic curves,** but that is a conclusion and not a statement. It rests on what the agencies leave out and what the browsers give up, on what newspapers have from people who do not want to be named, and on new mathematics that was published since October.
- **The advice is clear, and nearly everybody gives the same:** move to post-quantum methods soon. Where that takes longer, Germany and France ask for curves of at least 384 bits in the meantime.
- **No session of Nona is lost if the curve falls.** Secrecy and authentication rest on the key that two nodes share. What goes is the way back to safety after somebody got a copy of such a key.
- **The signatures of Nona do rest on the curve alone.** Whoever can compute the root key owns the realm, and by the rules so far a realm can never get another one.
- **No device is in use yet,** so nothing has to be repaired. The question is only what gets built when.

## What is on the record

| Date | Who | What they say |
|---|---|---|
| 30 November, 1 December | [CIRG](https://cirg.org/statements/1/), a group of cryptographers, and Britain's [NCSC](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research), about four papers from Anthropic on lattices | There is a new quantum attack on the kind of mathematics behind ML-KEM and ML-DSA. Its cost is far beyond anything possible. CIRG expects that it will be improved soon, and advises to go on with the move, to take the highest level that an application can support, and to combine methods with different mathematics |
| 2 December | The US offices ONCD, NSA and CISA, [together](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) | Companies have told them of discoveries that affect some of the cryptography in use. They see no threat that is immediate and widespread. No method is named |
| 2 December | NSA, "Immediate Actions to Push Toward Post-Quantum", PP-26-4956 | **Not read, its server refuses.** As two readers quote it ([Valsorda](https://words.filippo.io/nsa-advisory/), [Ivezic](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/)): operators of national security systems should look for elliptic curves other than P-384 and P-521, among other things. New root keys should have P-384 or RSA with 3,072 bits at least. It does not name P-256. By the second reader the NSA had already dropped P-256 in 2015 |
| 3 December | Britain's NCSC, in a briefing, by [report](https://therecord.media/uk-cryptography-cyber-encryption) | The discovery is new and valid, and concerns methods in use. It does not say which, nor whether it takes a quantum computer. There is no immediate threat. It does not expect criminals to be able to use it, and calls it a matter of national security. Its timetable stays: the most important systems by the end of 2030 |
| 3 December | [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) | It has confidence in its post-quantum standards, and will soon publish an earlier end for the older methods. On 27 December its page had nothing newer |
| 3 December | [Mozilla](https://blog.mozilla.org/en/mozilla/post-quantum-transition/) | It was not told what was found. It understands that at least one widely used method has become much weaker, without a quantum computer, and assumes that well-equipped states could use that. Where no post-quantum method is possible, Firefox will prefer P-384 |
| 3 to 10 December | [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), [Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) and [Apple](https://github.com/apple/apple-root-program/blob/main/policy.md), and Firefox by [report](https://postquantum.com/security-pqc/apple-root-program-p256-ca-deadlines/) | From 15 March 2027 on they trust no public certification authority with a key on P-256. Private ones are not affected in Chrome |
| 4 December | [RustCrypto](https://github.com/RustCrypto/elliptic-curves/commit/fd4844754fcbf2cd47b65dba0dc9de1231fa9239), whose package `p256` Nona uses | "As a precaution, we recommend against choosing P-256 for new applications." It names ML-KEM and ML-DSA instead. The reports say too little to estimate what an attack costs, or whether it would work on other curves of this size |
| 5 December | [Anthropic and OpenAI](https://www.anthropic.com/news/joint-statement-cryptography), together | Each has found weaknesses in some of the cryptography that protects the internet. They are in the mathematics. The post-quantum standards of NIST are not affected, and there is no immediate threat to the public. Both want to have moved their own systems by the middle of 2027. They do not publish how it works |
| 15 and 18 December | Germany's BSI, in a [notice](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html) and in the notes to its [guideline](https://www.bsi.bund.de/dok/TR-02102) | It speaks about the published papers (see below) and not about what the companies have found. If these papers are confirmed and improved, curves of 256 **and of 384** bits could fall below the level that BSI asks for. There is no acute danger from them, and in their present form the attacks are probably out of reach even for very strong attackers. Its advice: move to post-quantum methods quickly. Where that is not possible soon, replace curves of 256 bits by at least 384. That should not delay the move. P-256 together with ML-KEM-768 can be used in TLS 1.3 right away. Keys that were shared beforehand can add security |
| 18 December | France's ANSSI | **The notice was not read,** its server turns programs away. By [report](https://postquantum.com/security-pqc/bsi-384-bit-elliptic-curves/) it gives the same advice. By its [annex](https://cyber.gouv.fr/documents/872/ECC256_annexe.pdf), ML-KEM together with a curve of 256 bits does not fully meet its advice, and is accepted for a time of transition only. The annex lists shared keys as another way |
| 18 December | The chairs of [CFRG](https://mailarchive.ietf.org/arch/msg/cfrg/i5z1EfUaZzHU6EjZnZrqdhmQz6A/), the group for cryptography beside the IETF | Nobody has shown a practical break of a 256-bit curve in use. Further work on the new papers could make the margin much smaller in the short term. Larger curves are a short bridge |

## What experts conclude

| Who | Conclusion |
|---|---|
| [Filippo Valsorda](https://words.filippo.io/nsa-advisory/), 2 December | Curves of 256 bits are probably broken, or much weaker than was thought. This is concluded from what the NSA lists and leaves out. ML-KEM beside a curve at once, then ML-DSA. P-384 or RSA only as a stopgap |
| [Symbolic Software](https://symbolic.software/blog/2026-12-02-post-quantum-transition/), 2 December | No public sign of a practical break. The margin has probably become much smaller. Move within two to three years |
| [Neil Madden](https://neilmadden.blog/2026/12/04/is-elliptic-curve-crypto-broken/), 4 December, about a guess of Alfred Menezes | The signs would fit an attack with 2^85 steps on P-256 and 2^128 on P-384. Madden stresses that this is speculation, and finds that the list of the NSA is no evidence. The advice there is to combine ML-KEM with a curve, and to take 384 bits or more for that curve |
| [John Mattsson](https://mailarchive.ietf.org/arch/msg/cfrg/acB0xPQRXW_-FbprjbCuG7KEjm0/), one of the authors of the EDHOC drafts, 18 December | Go to post-quantum methods now, and spend no effort on larger curves |
| D. J. Bernstein, [21](https://mailarchive.ietf.org/arch/msg/cfrg/_Zc6u1x8H2b93UUP6ZBadmIjugg/) and [27 December](https://mailarchive.ietf.org/arch/msg/cfrg/9bxssfcsP1M_KZeLpI_zLWUgBso/) | Do not act on rumours. Always use several layers, in case one of them fails. And a warning against the curves of NIST, because code for them goes wrong more easily |
| [Matthew Green](https://mailarchive.ietf.org/arch/msg/cfrg/XgsEEhfHiWPWktLnuq9wjT9pSEs/), 25 December | Whoever combines two methods should leave enough margin in the classical one, too, until more is known. The mail supports a draft with P-521 beside ML-KEM-1024 |
| Rob Joyce, once head of cybersecurity at the NSA, 4 December, by [report](https://postquantum.com/security-pqc/256-bit-elliptic-curves-broken/) | Elliptic curves remain solid |
| [Marin Ivezic](https://postquantum.com/security-pqc/256-bit-elliptic-curves-broken/), 7 December | These curves are broken in the sense of cryptographers. The article calls that a belief, which its author cannot prove |

## What is rumour

- **The New York Times,** on [7 December](https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html) (read in a reprint) and on 9 December (read only in [reports](https://cointelegraph.com/news/anthropics-elliptic-curve-attack-could-cost-hundreds-of-millions-to-billions) about it), has it from people without names that the weakness is in elliptic curves, is more than theory and needs no quantum computer. One of them said that only a weaker form of them seems to be affected. Researchers of Anthropic are said to have estimated the cost of an attack at hundreds of millions to billions of dollars.
- **The Financial Times** is said to have heard that RSA with 2,048 bits is not affected ([report](https://postquantum.com/security-pqc/anthropic-openai-cryptography-weaknesses/)).
- **[Bruce Schneier](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html)** has heard from "a reliable source" that P-256 was broken. The post says that its author does not know the details, and that cryptographers use this word differently from others.
- **Prices of 12 million and of 860 billion dollars for one key** are both calculated from the guess of 2^85 steps ([overview](https://postquantum.com/security-pqc/256-bit-elliptic-curves-broken/)).

## What was published on the mathematics

- **Groups in [Bochum](https://eprint.iacr.org/2026/3187) and, by report, in [Zhejiang](https://eprint.iacr.org/2026/3020)** have described methods since October whose effort is said to grow more slowly with the size of the curve than that of any method before. (Of the first the abstract was read.) By the estimate of its authors it is no help at any size in use.
- **[Kaiyi Zhang](https://github.com/kzoacn/math) and [Eike Kiltz](https://hexagonmath.org/abs/2612.03048v1)** followed on 16 December with methods whose effort is said to grow more slowly still (overview and abstract read). Both are mostly the work of AI. Kiltz's page says that no human has checked and understood any of it, and Zhang's that the papers still await independent review. For a variant of Zhang's method a computer has checked a proof that the effort grows this slowly. It leaves open how large the constant in the exponent is. Independent review has begun and is not finished. For 256 bits neither is of practical use. Kiltz's page says so, and so does Zhang, according to [Scott Aaronson](https://scottaaronson.blog/?p=10496).

What a larger curve would bring depends on the kind of attack. The last column is our own arithmetic with Kiltz's formula, without the large factors that it leaves out. **It is no estimate of a cost.** Those who have put the factors in so far come to 2^429 steps and more for P-256, which is far worse than the best method so far ([overview](https://postquantum.com/security-pqc/ai-ecdlp-paper-pipeline/)). Nobody independent has reviewed these estimates, and nobody knows how small the factors can get. The column shows only how slowly the effort would grow:

| Curve | Best method so far | If the guess of Menezes were right | Leading part of Kiltz's formula |
|---|---|---|---|
| 256 bits | 2^128 steps | 2^85 | 2^87 |
| 384 bits | 2^192 | 2^128 | 2^111 |
| 521 bits | 2^260 | 2^174 | 2^133 |

## What nobody outside knows

Whether it is elliptic curves at all, and which. How the attack works, whether it takes a quantum computer, and what it costs: that much for every key, or mostly once for a curve that everybody uses. Whether P-384 loses as much. Mozilla writes that it is not believed to be at immediate risk. Whether the two companies have found the same thing. The New York Times has heard that OpenAI largely repeated what Anthropic had found. And when any of this will be published.

## What the makers of Nona's parts say

- **EDHOC.** The [draft for shared keys](https://datatracker.ietf.org/doc/draft-ietf-lake-edhoc-psk/) went to the IESG on 23 November. The [draft for post-quantum suites](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/) has ML-KEM-512 and ML-KEM-1024, and says that combinations with a curve could be registered later. No statement of the group about P-256 was found. For very narrow links ML-KEM is too large. In September the group asked CFRG for something smaller, and on 21 December one of the chairs of CFRG [passed the question on](https://mailarchive.ietf.org/arch/msg/lake/IaWmqVlZ-4XdoQ-yoRbG97K3Dxw/). There is no ready answer.
- **The combination.** CFRG's [draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) defines P-256 with ML-KEM-768 to the last byte, with test vectors. It is not final, a revised version has been asked for. The draft for EDHOC points to it.
- **COSE.** ML-DSA has an RFC, number [9964](https://www.rfc-editor.org/rfc/rfc9964). The IESG has approved [SLH-DSA](https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/), which rests on a hash function and nothing else. It is no RFC yet.
- **Mbed TLS.** No statement about the news on P-256 was found. TF-PSA-Crypto 1.3.0 of 16 November ([changes](https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/development/ChangeLog)) has a first part of ML-DSA, for the largest size only and not for applications yet. It has no ML-KEM.
- **Espressif.** No statement was found. Its [component](https://developer.espressif.com/blog/2026/10/esp32-post-quantum-cryptography/) with ML-KEM and ML-DSA is meant for trials.
- **RustCrypto.** Its packages [`ml-kem`](https://crates.io/crates/ml-kem), [`ml-dsa`](https://crates.io/crates/ml-dsa) and [`slh-dsa`](https://crates.io/crates/slh-dsa) have had no independent audit, as each of them says.
- **The test partners.** lakers knows P-256 and nothing else ([audit](../Own%20protocol%20libraries%20and%20post-quantum/library_audit.md)). libedhoc takes its cryptography from outside, by its [own description](https://github.com/kamil-kielbasa/libedhoc), and has a first suite with ML-KEM-512 for trials. So a test program could teach it `nona-1`.

## Where Nona relies on P-256

"Falls" means here: somebody can compute the private key from a public key at a price that they are ready to pay.

| Place | State | If P-256 falls | What holds all the same |
|---|---|---|---|
| **The handshake `nona-0`** ([chapter 2](../../spec/02-session.md), section 3) | Built | Whoever listens can read the name of the shared key, which is random and changes every time. **Whoever also has a copy of one shared key,** and has recorded every handshake since, can work out all later keys. From the next handshake on they can read everything, and give orders in the name of the Head. As long as they only read, nothing shows it | Secrecy and authentication, as long as nobody has such a copy. And what was sent before it, if the earlier keys are really gone (section 9.13 of the draft, and [open question 43](../../docs/open-questions.md#to-find-out)) |
| **The handshake `nona-1`** | Planned | Nothing | The shared key and ML-KEM-768 |
| **The handshake with credentials** (step 8 of the [session layer](../../docs/roadmap.md#building-the-session-layer)) | Not designed | With P-256 alone, anybody could pose as a node whose credential they have seen, and read everything, also from a recording | Nothing. So [ADR-0027](../../docs/decisions/0027-post-quantum-sessions.md) plans it with ML-KEM or ML-DSA |
| **The root signs the credentials of Heads** ([chapter 1](../../spec/01-credentials.md)) | Built | **The realm is lost.** The attacker makes Heads. With the highest epoch that there is, the nodes refuse the real ones for good | Until Phase 6 only the cable brings a node such a credential without a session. After that, nothing |
| **Heads sign the credentials of Extensions and Clients** | Built | Every Head accepts a forged Extension or Client, with any tags | Until the handshake with credentials exists, a forged credential brings nobody a session, because that takes a shared key. After that, nothing |
| **Leases and rule tables** | Phase 2, one signature | Somebody can forge what a Head orders | They come from the Head itself, under a session or over the cable. That does not stop somebody who has a copy of a shared key as well |
| **The manifests of updates** | Phase 2, two signatures | Nothing | ML-DSA-65 |
| **Grants, and the entries of the event log** | Phases 6 and 7, open | Forged rights, and a forged history | Only what a Head gets from the signer itself |
| **The proof at onboarding that a node has the key behind its name** ([open question 55](../../docs/open-questions.md#to-find-out)) | Phase 1, open | A device can pose as another node there | Somebody holds the device in their hands, and a Head admits no second device under a name that it knows |
| **The names of nodes and realms** | Built | Nothing. A name is a digest and stays unique. But to have the key behind it proves nothing any more | |
| **Onboarding without a cable** | Later | Many methods for that rest on a curve. Then the first shared key can be read | The way over the cable |
| **Rules between two nodes without a Head** ([ADR-0006](../../docs/decisions/0006-extension-autonomy.md)) | Later | The group mode of OSCORE, which is planned for it, signs with a key on a curve. So orders can be forged | Nothing |
| **Browsers, phones, and services outside** | Phases 4 and 8, open | Somebody could pose as the Head to a browser, or as a service to a Head, and read what the two say to each other. It depends on the methods that they bring. Many of them sign with P-256 today | [Open question 21](../../docs/open-questions.md#to-find-out) |
| **The carriers between two sites** | Phase 7 | Somebody could take over the address of a Head there, and see who talks to whom | Nona trusts no carrier |
| **Wi-Fi and Bluetooth themselves** | Phase 1 and later | Their own protection | Nona trusts no link |
| **Secure boot of the chip** | Hardened profile only | Nothing on the ESP32-S3, which uses RSA. The C2 and the C61 of the same maker have only curves for it (`soc_caps.h` of ESP-IDF v6.1.1) | |

Two things in there are easy to miss:

- **The public key of the root is no secret.** Anybody can compute it from a single credential of a Head, and those are shown to everybody. The ID of the realm in it confirms the result. This was tried with 25 credentials from the [test vectors](../../spec/vectors/01-credentials.txt), and it worked every time. That is a property of ECDSA.
- **A backup of a Head contains the shared keys of all its nodes.** As long as the curve holds, it is of no use to somebody who only listens, once every node has made a new key. If the curve falls, it opens everything after it for whoever has recorded every handshake since. If one of a node is missing, the rest of that node stays closed. For the same reason the encryption of a backup must not rest on a curve. And it can also contain the private keys of the Head ([ADR-0046](../../docs/decisions/0046-the-files-of-a-head.md)). Whoever has those can sign in its name, and for that no curve has to fall.

**How likely is that for a household?** Today nobody computes such a key to get at a heater. A lost backup, a thief, or a fault in our own new code are far likelier. But "too expensive for a household" is a weak argument. The two prices that were calculated are for one key. What the one in the New York Times covers, nobody says. And everybody uses the same curve. Since 2012 a method is known where most of the effort is needed only once for a curve, and each key after that is much cheaper ([overview](https://postquantum.com/post-quantum/is-p256-broken/)). For P-256 its first part is far out of reach. Whether the new findings are of this kind, nobody outside knows. And a root key has to last for many years, while attacks only get cheaper.

## What the options cost

### Sessions

The times are for a node on the ESP32-S3 at 240 MHz, and in brackets at 80 MHz, with the settings that [ADR-0043](../../docs/decisions/0043-limits-of-the-session-profiles.md) proposes. With those of ESP-IDF a handshake of `nona-0` takes 0.26 seconds and not 0.12. What P-256 and ML-KEM-768 take was measured in [spike S1](../Session%20layer%20on%20the%20ESP32-S3/measurements.md). What P-384 takes is an estimate, see below. The sizes are without CoAP. With it `nona-0` has about 180 bytes.

| Key exchange beside the shared key | Four messages | Computing | More memory at the peak | ESP-NOW frames (1,470 / 250 bytes) | LoRa, on the air at the fastest / slowest setting |
|---|---|---|---|---|---|
| P-256 (`nona-0`) | 92 bytes | 0.12 s (0.35) | 6 KB | 4 / 4 | 0.3 s / 7 s |
| **P-256 and ML-KEM-768 (`nona-1`)** | 2.4 KB | 0.13 s (0.38) | 23 KB | 4 / 13 | 4 s / 2 min |
| P-384 | 141 bytes | about 0.27 s (0.8) | not measured | 4 / 4 | 0.3 s / 8 s |
| P-384 and ML-KEM-768 | 2.5 KB | about 0.28 s (0.8) | not measured | 4 / 13 | 4 s / 2 min |
| P-384 and ML-KEM-1024 | 3.4 KB | about 0.3 s (0.9) | not measured | 6 / 16 | 5.5 s / 3 min |
| ML-KEM-768, no curve | 2.3 KB | about 0.02 s (0.05) | about 23 KB | 4 / 12 | 4 s / 2 min |

- **P-256 takes nearly all of the time.** Without a curve the handshake would be seven times as fast. But then only the shared key is left if ML-KEM or its code fails.
- **P-384 alone** is a suite of EDHOC (24) with another hash function. A shared key belongs to one hash function, so every pair would need a new one. lakers does not know it.
- **P-384 beside ML-KEM-768** is defined in a [draft for certificates](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/), with test vectors. TLS and CFRG's draft, to which that for EDHOC points, have P-384 only with ML-KEM-1024. At the slow clock every handshake with P-384 takes longer than the 0.5 seconds that ADR-0043 proposes as a limit.
- **`nona-1` does not fit into a datagram as chapter 2 has it.** That allows 1,152 bytes. With the pair of CFRG's draft, message 1 needs a datagram of 1,285 bytes and message 2 one of 1,170. Wi-Fi and Ethernet carry 1,500 with all headers, and the long frames of ESP-NOW 1,470. So there it needs a higher limit, and nothing has to be split. LoRa and the short frames of ESP-NOW need that. On a path through the internet only 1,280 bytes are sure to get through with IPv6, and message 1 has 1,333 there with its headers.
- **LoRa.** The calculation assumes that a sender may be on the air for 1 % of the time. In the EU that is allowed from 868.0 to 868.6 MHz, and is counted over an hour ([Decision 2025/105](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32025D0105), in the annex). So it is 36 seconds in each. At the fastest setting a handshake with `nona-1` fits into that, and nobody has to wait. At the slowest each side needs about a minute on the air, so it takes about two hours. Chapter 2 gives up a handshake after 100 seconds, so there it needs other times.

### Signatures

Lattices are the mathematics behind ML-KEM and ML-DSA, as curves are behind P-256.

| | Public key | Signature | A check on the node | What it rests on |
|---|---|---|---|---|
| ES256, today | 64 bytes | 64 bytes | 0.12 s, measured | P-256 |
| ES384 | 96 | 96 | about 0.27 s, estimated | P-384 |
| ML-DSA-65 | 1,952 | 3,309 | about 0.02 s in Espressif's sample, not measured on our board. 10 KB of stack | Lattices |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 0.04 to 0.07 s, calculated from about 2,200 hashes | SHA-256 only, which Nona needs anyway |

With ML-DSA-65 beside ES256 for the root and for the Heads, the credential of a Head grows from 319 bytes to 5.6 KB, and that of an Extension from 273 bytes to 3.6 KB. A node then keeps 11 KB for its realm and not 0.7. On LoRa at the fastest setting, the credential of a Head is on the air for nine seconds, a quarter of what a sender may use in an hour. That happens whenever the epoch rises: when a Head is withdrawn, or gets other keys or tags. Every datagram is for one node, and a gateway has the 36 seconds only once for all of its nodes. So it needs these nine seconds for each of them, or four and a half minutes at the slowest setting. An entry of the event log with both signatures would grow by 3.3 KB. One signature for many entries would keep that small.

SLH-DSA would be the most cautious choice for a root key, because it needs neither curves nor lattices. The library for a node, [slhdsa-c](https://github.com/pq-code-package/slhdsa-c), calls itself unfinished. [mldsa-native](https://github.com/pq-code-package/mldsa-native) has machine-checked proofs, and AWS uses it.

### Work

- **`nona-1` over UDP:** a second profile in chapter 2, with longer datagrams. The interface to the key exchange already has the shape for it on both sides. The code sets aside 32 bytes for a key. The new ones have more than a thousand, so the caller has to provide the room. The proofs in C hold for messages of any size. The Head needs a library for ML-KEM ([open question 15](../../docs/open-questions.md#to-find-out)). The test vectors can take the ten complete examples of CFRG's draft.
- **ML-DSA-65:** a second method in chapter 1, longer limits (1,024 bytes today), two root keys in `nona`, a second key for records in `nonad`, and room for 6 KB while a node checks a credential. The rules for several signatures exist and are tested. The [programs behind the test vectors](../../docs/decisions/0039-the-programs-behind-the-test-vectors.md) have to sign Nona's own records with it, and may only have AES and P-256 of their own so far.
- **P-384 instead:** every place where P-256 stands today, another suite, other vectors. And all of it again when the post-quantum methods come.

## How the estimates were made

- **P-384:** the library of the node, TF-PSA-Crypto 1.1.2, was compiled for the development machine with numbers in pieces of 32 bits and without assembly. For P-256 the parts then have nearly the same proportions as on the StickS3: a key pair, a shared secret and a check of a signature take 1 : 2.8 : 4.4 there, and 1 : 2.7 : 4.2 on the stick. P-384 takes 2.1, 2.4 and 2.3 times as long in the same build. The check of a key that arrives was not compared, and was taken as 3.4 times as long.
- **Sizes and time on the air:** with [handshake_cost.py](../Own%20protocol%20libraries%20and%20post-quantum/handshake_cost.py) of 22 December. It has no rows for what is new here: `psk(1249, 1153, 8)` for `nona-1`, `psk(48, 48, 16)` and one byte more for suite 24, `psk(1281, 1185, 8)` and `psk(1665, 1665, 16)` for P-384 with ML-KEM, and `lora(5600, 7, 255, 6)` for a credential. A datagram has 30 bytes more than message 1, and 13 more than message 2, because the script gives a Head one byte for its ID and chapter 2 two (section 3.7).
- **Not done:** ML-DSA-65, SLH-DSA and P-384 have not run on the board.
- **Other instances of the same assistant** have read this note. Three did on the same day, each for itself: one held 87 claims against the sources, one compared the part about Nona with the repository and computed the numbers again, and one formed an opinion of its own first. They had more than fifty findings. Nearly all were taken over, and the recommendation in the record changed as well. Later one more computed the sizes and times again and held more than 40 claims against the sources, one tried to refute its findings, and one read what had changed because of them. After the programs were merged, others read it once more. **Nobody from outside has read it.**

## What is still uncertain

- What the companies have found, see above. A publication can change this note within a day.
- Nobody has proved that EDHOC with ML-KEM withstands an attacker with a quantum computer. The [draft](https://datatracker.ietf.org/doc/draft-ietf-lake-pqsuites/) leaves that for later. Against ordinary computers it says that nothing changes.
- ML-KEM and ML-DSA are younger than elliptic curves, and the same kind of research is directed at them. That is the reason to combine them with something else.
