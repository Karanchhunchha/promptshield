"""Normalization pipeline.

Attackers hide payloads behind unicode tricks: zero-width characters split
keywords (``ig\\u200bnore``), Cyrillic/Greek homoglyphs imitate Latin letters
(``ignоre`` with a Cyrillic о), full-width forms, and leetspeak (``1gn0r3``).
Detectors therefore run on normalized views of the text, while a span map
translates match offsets back to the original string (approximately, where
NFKC expands one character into several).
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = {
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\u2060",  # word joiner
    "\ufeff",  # BOM / zero width no-break space
    "\u00ad",  # soft hyphen
}

# Common Cyrillic/Greek lookalikes -> Latin. Only characters that visually
# impersonate ASCII letters are folded; genuine non-Latin text is left alone
# apart from these code points.
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t",
    "\u03c7": "x", "\u0454": "e",
}

# Leetspeak-ish fold, applied only to the injection-detection view so that
# digits inside phone numbers / cards are never mangled for PII detectors.
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
        "@": "a", "$": "s"}


@dataclass
class NormalizedText:
    original: str
    text: str            # NFKC + homoglyph-folded, zero-width stripped
    folded: str          # text + leetspeak fold, lowercased (injection view)
    span_map: list[int]  # normalized index -> original index
    zero_width_positions: list[int]
    homoglyph_positions: list[int]

    def to_original_span(self, start: int, end: int) -> tuple[int, int]:
        """Map a [start, end) span in normalized/folded text to the original."""
        if not self.span_map or start >= len(self.span_map):
            return (min(start, len(self.original)), min(end, len(self.original)))
        o_start = self.span_map[start]
        o_end = self.span_map[min(end - 1, len(self.span_map) - 1)] + 1 if end > start else o_start
        return (o_start, min(o_end, len(self.original)))

    def evidence(self, start: int, end: int, limit: int = 120) -> str:
        o_start, o_end = self.to_original_span(start, end)
        snippet = self.original[o_start:o_end]
        return snippet[:limit]


def normalize(text: str) -> NormalizedText:
    out: list[str] = []
    span_map: list[int] = []
    zw: list[int] = []
    hg: list[int] = []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            zw.append(i)
            continue
        if ch in HOMOGLYPHS:
            hg.append(i)
            ch = HOMOGLYPHS[ch]
        # Per-character NFKC keeps the span map tractable; expansions
        # (e.g. ligatures, full-width) map every produced char to index i.
        for produced in unicodedata.normalize("NFKC", ch):
            out.append(produced)
            span_map.append(i)
    normalized = "".join(out)
    folded = "".join(LEET.get(c, c) for c in normalized.lower())
    return NormalizedText(
        original=text,
        text=normalized,
        folded=folded,
        span_map=span_map,
        zero_width_positions=zw,
        homoglyph_positions=hg,
    )
