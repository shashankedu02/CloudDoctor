"""Find the line of each statement in an IAM policy file, so findings can point at the right place.

The policy is parsed by `json`; this module only scans the original text to learn where each element of the
`Statement` array starts. It never interprets the policy.
"""

from __future__ import annotations


def _skip_string(text: str, i: int) -> int:
    """`i` is at an opening quote. Return the index just after the closing quote."""
    i += 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            return i + 1
        else:
            i += 1
    return len(text)


def _skip_value(text: str, i: int) -> int:
    """Return the index just after the JSON value that starts at `i` (whitespace already skipped)."""
    if text[i] == '"':
        return _skip_string(text, i)
    if text[i] in "{[":
        depth = 0
        while i < len(text):
            ch = text[i]
            if ch == '"':
                i = _skip_string(text, i)
                continue
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return len(text)
    while i < len(text) and text[i] not in ",}] \t\r\n":
        i += 1
    return i


def _skip_ws(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t\r\n﻿":
        i += 1
    return i


def _top_level_value_start(text: str, key: str) -> int | None:
    """Index where the value of top-level `key` starts, or None."""
    i = _skip_ws(text, 0)
    if i >= len(text) or text[i] != "{":
        return None
    i += 1
    while i < len(text):
        i = _skip_ws(text, i)
        if i >= len(text) or text[i] == "}":
            return None
        if text[i] == ",":
            i += 1
            continue
        if text[i] != '"':
            return None
        end = _skip_string(text, i)
        name = text[i + 1 : end - 1]
        i = _skip_ws(text, end)
        if i >= len(text) or text[i] != ":":
            return None
        i = _skip_ws(text, i + 1)
        if name == key:
            return i
        i = _skip_value(text, i)
    return None


def statement_lines(text: str) -> list[int]:
    """1-based line number of each statement, in order. Empty list when the layout is not recognised."""
    start = _top_level_value_start(text, "Statement")
    if start is None or start >= len(text):
        return []
    offsets: list[int] = []
    if text[start] == "{":
        offsets.append(start)
    elif text[start] == "[":
        i = start + 1
        while i < len(text):
            i = _skip_ws(text, i)
            if i >= len(text) or text[i] == "]":
                break
            if text[i] == ",":
                i += 1
                continue
            offsets.append(i)
            i = _skip_value(text, i)
    return [text.count("\n", 0, offset) + 1 for offset in offsets]
