# SPDX-License-Identifier: MIT OR Apache-2.0
"""The rules of the specification, written down once more.

This is neither the Rust side nor the C side, and it has nothing from either of them. It was
written from the text of the chapters, and it computes the expected results of the test vectors.
Every module names the sections that it follows.

It is made to be read and compared, not to be used. The cryptography in it is slow, it takes more
time for some keys than for others, and it wipes nothing. No node may run any of this.
"""
