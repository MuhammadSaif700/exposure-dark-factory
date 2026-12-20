"""Convert ecosystem-specific spellings to comparable, hashable version keys."""

from functools import lru_cache
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"{CORE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.dev|\.post)({NUMBER}))?")
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_RUN = re.compile(r"([^0-9]*)([0-9]*)")
CRANE_CHAR = {"~": 0, ".": 128, "+": 129}
CRANE_END = ((1,), 0)


def crane_part(part):
    runs = []
    for match in CRANE_RUN.finditer(part):
        letters, digits = match.groups()
        if not (letters or digits):
            break
        if len(digits) > 9:
            raise ValueError("Overlong digit run.")
        runs.append((tuple(CRANE_CHAR.get(char, ord(char)) for char in letters) + (1,), int(digits or "0")))
    if runs[-1] == CRANE_END:
        runs.pop()
    return (*runs, CRANE_END)


@lru_cache(maxsize=8192)
def version(ecosystem, text):
    if len(text) > 64:
        raise ValueError("Overlong version.")
    if ecosystem == "plain" and (match := PLAIN.fullmatch(text)):
        return tuple(map(int, match.groups()))
    if ecosystem == "wren" and (match := WREN.fullmatch(text)):
        major, minor, patch, prerelease = match.groups()
        identifiers = []
        for identifier in prerelease.split(".") if prerelease else ():
            if identifier.isascii() and identifier.isdigit():
                if not re.fullmatch(NUMBER, identifier):
                    raise ValueError("Invalid numeric prerelease identifier.")
                identifiers.append((1, int(identifier)))
            else:
                identifiers.append((0, identifier))
        return int(major), int(minor), int(patch), prerelease is None, tuple(identifiers)
    if ecosystem == "heron" and (match := HERON.fullmatch(text)):
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        return int(epoch or "0"), components + (0,) * (5 - len(components)), HERON_SUFFIX[suffix], int(number or "0")
    if ecosystem == "crane" and (match := CRANE.fullmatch(text)):
        epoch, upstream, revision = match.groups()
        return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("Invalid version.")
