# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reads the test cases by other people that are in the folder published."""

import pathlib

FOLDER = pathlib.Path(__file__).resolve().parents[1] / "published"


def read(name):
    """The words of every case in this file. Its first lines say what they are."""
    lines = (FOLDER / name).read_text(encoding="utf-8").splitlines()
    return [line.split(" ") for line in lines if not line.startswith("#")]
