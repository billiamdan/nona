# The programs behind the vectors of chapter 1

They compute the files in [spec/vectors](../../README.md) that begin with `01`. They share no code with the implementations in Rust and in C, not even a library: the curve, the encoding and the checks are written out here, from the text of the [specification](../../../01-credentials.md) alone. They need Python 3.9 or later and nothing else.

| File | What it is |
|---|---|
| `p256.py` | ECDSA on P-256 in plain integers. Slow, and no secret is safe with it |
| `strict.py` | The strict form of CBOR, a writer and a reader |
| `model.py` | What a reader checks, row by row. A third version of the rules |
| `make_credentials.py` | Writes `01-credentials.txt` and `01-making.txt` |
| `make_signatures.py` | Writes `01-signatures.txt` |
| `check.py` | Reads lines with questions and answers from the standard input, and says where the model differs: `python3 check.py < ../../01-credentials.txt` |
| `check_cddl.py` | Asks the CDDL tool of the author of CDDL whether [01-credentials.cddl](../../../01-credentials.cddl) allows what the model allows. Only this one needs something from elsewhere: `gem install cddl` |

What the expected results come from:

- **For every root and every credential** in `01-credentials.txt` the refusal, or that there is none, is stated by hand in `make_credentials.py`, and the model has to agree. What an accepted one contains comes from the model.
- **The lines about keys, IDs and small credentials** are written without asking the model. `check.py` compares them with it.
- **In `01-making.txt`** the refusals are stated by hand only, and the Rust side has to agree.

So whoever changes a rule in chapter 1 changes `model.py` and the cases, and runs

```bash
python3 make_credentials.py
```

With `--check` it writes nothing, and exits with 1 if a file is not what it would make.

`make_signatures.py` needs published data, which are not in this repository. It gets the folder that contains them:

| Where in the folder | What | From | Licence |
|---|---|---|---|
| `ecdsa_secp256r1_sha256_p1363_test.json` | All 262 cases of Wycheproof for this algorithm | https://github.com/C2SP/wycheproof, `testvectors_v1/` | Apache-2.0 ([LICENSE-APACHE](../../../../LICENSE-APACHE)) |
| `cose-wg/` | `RFC8152/Appendix_C_1_1.json` to `Appendix_C_1_4.json`, `ecdsa-examples/ecdsa-01.json`, `ecdsa-04.json` and `ecdsa-sig-01.json`, `sign-tests/sign-pass-01.json` and `-02`, `sign1-tests/sign-pass-01.json` to `-03` | https://github.com/cose-wg/Examples | In the public domain (The Unlicense) |

These examples also state which bytes a signature covers, so they check `signed_bytes` in `model.py`. The cases keep these licences in `01-signatures.txt`. From RFC 6979 a private key and a signature stand in the program itself, and from RFC 8392 a private key and a signed token. What belongs to these is computed, and has to fit them.
