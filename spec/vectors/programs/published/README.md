# Test cases by other people

Nona did not write these. Each file is a selection, brought into a form with one case in a line, and its first lines say what was changed. Only what [the programs](../README.md) use is here. The files keep the licences below, and not those of the rest of the repository.

| File | Source | What it holds | Licence |
|---|---|---|---|
| [rfc8949.txt](rfc8949.txt) | [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.txt), Appendices A and F | All 81 examples of CBOR and all 94 that are malformed | Revised BSD |
| [draft-ietf-cbor-serialization-13.txt](draft-ietf-cbor-serialization-13.txt) | [draft-ietf-cbor-serialization-13](https://www.ietf.org/archive/id/draft-ietf-cbor-serialization-13.txt), Appendix K.2 | 17 of the 25 examples, with 58 of the 89 encodings: those that the vectors use | Revised BSD |
| [rfc3610.txt](rfc3610.txt) | [RFC 3610](https://www.rfc-editor.org/rfc/rfc3610.txt), section 8 | The 12 packet vectors of AES-CCM with a tag of 8 bytes, of 24 | The paragraph of the Internet Society that stands in the file |
| [nist-ccm-vtt128.txt](nist-ccm-vtt128.txt) | [NIST, CCM Test Vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes), file `VTT128.rsp` | The 10 cases of AES-CCM with a tag of 8 bytes | Not protected in the United States. [NIST allows](https://www.nist.gov/open/license) everybody else to use, change and distribute it, too |
| [wycheproof-ecdh-secp256r1.txt](wycheproof-ecdh-secp256r1.txt) | [Wycheproof](https://github.com/C2SP/wycheproof), file `testvectors_v1/ecdh_secp256r1_ecpoint_test.json` | 317 of the 355 cases for the key exchange on P-256: those that differ in what Nona sends | Apache-2.0 ([LICENSE-APACHE](../../../../LICENSE-APACHE)) |
| [wycheproof-ecdsa-secp256r1.txt](wycheproof-ecdsa-secp256r1.txt) | [Wycheproof](https://github.com/C2SP/wycheproof), file `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` | All 262 cases for signatures on P-256 with SHA-256 | Apache-2.0 ([LICENSE-APACHE](../../../../LICENSE-APACHE)) |
| [cose-wg-es256.txt](cose-wg-es256.txt) | [Examples of the COSE working group](https://github.com/cose-wg/Examples) | 11 right signatures with ES256 on P-256, each with what it covers. They are from the folders `RFC8152`, `ecdsa-examples`, `sign-tests` and `sign1-tests`, which have more | In the public domain ([The Unlicense](https://unlicense.org)) |
| [cose-wg-ecdh-es.txt](cose-wg-ecdh-es.txt) | The same, folder `ecdh-direct-examples` | The three keys that are derived there with ECDH-ES and HKDF with SHA-256 on P-256 | The same |

Shorter examples stand in the modules of [cases](../cases/), each with the document that it is from: those of RFC 5869, 6979, 7252, 7641, 7959, 8392, 8613 and 9529, of draft-ietf-lake-edhoc-psk-11, and those of NIST for SHA-256 (FIPS 180-4).

## The Revised BSD licence

RFC 8949 and the draft are documents of the IETF. What a computer can process in them, such as these examples, is a Code Component. For that the [legal provisions of the IETF Trust](https://trustee.ietf.org/license-info), section 4.c, give this licence:

> Copyright (c) 2020, 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.
>
> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
>
> - Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
> - Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
