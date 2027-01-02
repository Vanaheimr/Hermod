#!/usr/bin/env python3
"""
Writes UnicodeTables.txt, what Hermod has to know of Unicode where .NET runs without ICU.

    python3 make-tables.py > UnicodeTables.txt

Needs Python's own "unicodedata", and of the package "idna" the joining types and the scripts
(ArabicShaping.txt and Scripts.txt of the Unicode Character Database).
"""

import sys
import unicodedata as ucd

from idna import idnadata

sys.stdout.reconfigure(encoding="ascii", newline="\n")

EVERY = [c for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF]


def ranges(points):
    """[1, 2, 3, 7] -> "0001..0003", "0007" """
    points = sorted(points)
    start = 0
    for i in range(1, len(points) + 1):
        if i == len(points) or points[i] != points[i - 1] + 1:
            first, last = points[start], points[i - 1]
            yield f"{first:04X}" if first == last else f"{first:04X}..{last:04X}"
            start = i


def table(name, classes):
    """One line per range: the code points, and their class."""
    print(f"\n@{name}")
    lines = [(r, cls) for cls, points in classes.items() for r in ranges(points)]
    for r, cls in sorted(lines, key=lambda line: int(line[0].split("..")[0], 16)):
        print(r, cls)


def grouped(points, of):
    classes = {}
    for c in points:
        classes.setdefault(of(chr(c)), []).append(c)
    return classes


print(f"""# What the SMTP stack has to know of Unicode, which String.Normalize and IdnMapping do not
# say where .NET runs without ICU. Written by make-tables.py - do not edit.
#
# Derived from the Unicode Character Database, {ucd.unidata_version}; @joining and @script: {idnadata.__version__}.
# Copyright (c) 1991-2024 Unicode, Inc. All rights reserved.
# Distributed under the Terms of Use in https://www.unicode.org/copyright.html""")

# --- UAX #15: normalization --------------------------------------------------------------------

table("combining", grouped([c for c in EVERY if ucd.combining(chr(c))], ucd.combining))

# "=" a canonical decomposition, "!" one that is not composed again (the composition exclusions),
# "~" a compatibility decomposition. Hangul syllables are computed.
print("\n@decomposition")
for c in EVERY:
    mapping = ucd.decomposition(chr(c))
    if not mapping or 0xAC00 <= c <= 0xD7A3:
        continue
    if mapping[0] == "<":
        kind, mapping = "~", mapping.split("> ")[1]
    else:
        kind = "=" if ucd.normalize("NFC", chr(c)) == chr(c) else "!"
    print(f"{c:04X} {kind}{mapping}")

# --- RFC 5892 2.1: LetterDigits, the marks of them apart. What is not here is no letter in this
# version of Unicode, whatever the one of .NET has: RFC 5891 5.4, "unassigned in the version of
# Unicode being used by the application" -------------------------------------------------------

LETTERS  = {"Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"}

table("letter", grouped([c for c in EVERY if ucd.category(chr(c)) in LETTERS],
                        lambda c: "M" if ucd.category(c) in ("Mn", "Mc") else "L"))

# --- RFC 5892: the letters that are not stable under case folding, but for the capitals ------

CHEROKEE = range(0x13A0, 0x13F6)      # capitals that are folded to themselves


def unstable(c):
    # 2.2: cp .ne. NFKC(casefold(NFKC(cp)))
    return ucd.normalize("NFKC", ucd.normalize("NFKC", chr(c)).casefold()) != chr(c)


letters = [c for c in EVERY if ucd.category(chr(c)) in LETTERS]

assert all(unstable(c) for c in letters if ucd.category(chr(c)) == "Lu" and c not in CHEROKEE
                                       and ucd.normalize("NFKC", chr(c)).casefold() != chr(c))

table("folded", {"F": [c for c in letters if unstable(c)
                                         and ucd.category(chr(c)) != "Lu"
                                         and ucd.normalize("NFKC", chr(c)) == chr(c)]})

# Capitals that no folding changes.
table("uncased", {"U": [c for c in letters if ucd.category(chr(c)) == "Lu" and not unstable(c)]})

# --- RFC 5893: the bidirectional class, where it is not L -------------------------------------

CONTEXT = [0x2D, 0xB7, 0x375, 0x5F3, 0x5F4, 0x30FB, 0x200C, 0x200D, 0x6FD, 0x6FE, 0xF0B, 0x3007]

table("bidi", grouped([c for c in sorted(set(letters + CONTEXT)) if ucd.bidirectional(chr(c)) != "L"], ucd.bidirectional))

# --- RFC 5892 Appendix A: the contextual rules ------------------------------------------------

joining = {}
for c, cls in idnadata.joining_types.items():
    if chr(cls) in "LDRT":
        joining.setdefault(chr(cls), []).append(c)
table("joining", joining)

table("script", {name: [c for packed in idnadata.scripts[name] for c in range(packed >> 32, packed & 0xFFFFFFFF)]
                 for name in ("Greek", "Hebrew", "Hiragana", "Katakana", "Han")})
