# SPDX-License-Identifier: MIT OR Apache-2.0
"""How a file of test vectors is written, and how a result is compared with what is stated."""


class Disagreement(Exception):
    """What the model computes is not what the case states. One of the two is wrong."""


class VectorFile:
    """Collects the lines of one file, and counts the cases among them."""

    def __init__(self, heading):
        self.heading = heading
        self.clear()

    def clear(self):
        """Begins again. The heading stands in the file as comments."""
        self.lines, self.count = [], 0
        self.comment(self.heading)

    def blank(self):
        self.lines.append("")

    def comment(self, text):
        self.lines += [f"# {line}".rstrip() for line in text.strip("\n").split("\n")]

    def section(self, text):
        """A comment that is about all cases up to the next one."""
        self.blank()
        self.comment(text)

    def story(self, title):
        """Nothing carries over from the story before."""
        self.lines.append(f"story {title}")

    def case(self, question, result, stated=None, joined_by=" = "):
        """Adds a line, if the result fits what is stated about it. Returns the result.

        Something is stated about every result that is not only bytes. It can end in "..." if there
        are bytes behind it that only the model can compute.
        """
        if stated is None:
            fits = all(letter in "0123456789abcdef -" for letter in result)
        elif stated.endswith("..."):
            fits = result.startswith(stated[:-3])
        else:
            fits = result == stated
        if not fits:
            story = next((line for line in reversed(self.lines) if line.startswith("story ")), "")
            raise Disagreement(f"{story}\n{question}\n  model:  {result}\n  stated: {stated}")
        self.lines.append(f"{question}{joined_by}{result}")
        self.count += 1
        return result

    def text(self):
        """The whole file. Its last line lets a reader notice that a case has been left out."""
        return "\n".join([*self.lines, f"cases {self.count}"]) + "\n"


def in_hex(data):
    return data.hex() or "-"


def from_hex(word):
    return b"" if word == "-" else bytes.fromhex(word)


def or_none(word):
    """The bytes that the word stands for, where "none" can stand for nothing at all."""
    return None if word == "none" else from_hex(word)


def flipped(data, place, bits=0x01):
    """The same bytes, but at this place these bits are changed."""
    changed = bytearray(data)
    changed[place] ^= bits
    return bytes(changed)
