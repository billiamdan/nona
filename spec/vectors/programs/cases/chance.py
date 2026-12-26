# SPDX-License-Identifier: MIT OR Apache-2.0
"""Random bytes that are the same each time, so that a file can be made again."""

import contextlib
import random

from model import p256


class Chance(random.Random):
    """What comes out depends on the seed and on the order in which the stories ask for it.

    So a new story in the middle of a file changes the bytes of all stories after it, unless it
    has bytes of its own.
    """

    @contextlib.contextmanager
    def bytes_of_its_own(self, seed):
        before = self.getstate()
        self.seed(seed)
        yield
        self.setstate(before)

    def private_key(self):
        while True:
            key = self.randbytes(p256.SIZE)
            if p256.is_private_key(key):
                return key
