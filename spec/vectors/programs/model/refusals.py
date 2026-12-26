# SPDX-License-Identifier: MIT OR Apache-2.0
"""How every part of the model says that a rule is broken."""


class Refused(Exception):
    """The text is the name that the specification gives to the first rule that is broken."""


class Unreadable(Exception):
    """The same for bytes that are not even a message of CoAP (chapter 2, sections 1.9 and 2.1)."""
