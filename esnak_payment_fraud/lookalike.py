"""Lookalike (typosquat) domain generator and registration checker.

Fraudsters register domains that look like yours — ``yourcompany-secure.com``,
``yourcornpany.com``, ``yourcompany.co`` — and invoice your customers or your
own staff from them. This module generates the plausible variants of a domain
and checks which ones actually resolve, so you can find the dangerous ones
before they are used against you.

Example:
    >>> variants = generate_variants("esnak.com")
    >>> live = check_variants(variants)   # network lookups
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable, Optional

# Letters that look alike on screen (homoglyphs / visual confusions).
HOMOGLYPHS = {
    "a": ["@"], "b": ["d"], "c": ["e", "o"], "d": ["b"], "e": ["c"],
    "g": ["q"], "h": ["n"], "i": ["l", "1"], "l": ["i", "1"], "m": ["rn", "n"],
    "n": ["m", "h"], "o": ["0"], "p": ["q"], "q": ["g", "p"], "r": ["n"],
    "s": ["5"], "t": ["f"], "u": ["v"], "v": ["u"], "w": ["vv"], "y": ["v"],
    "0": ["o"], "1": ["l", "i"],
}

# Keyboard neighbours, for fat-finger typos.
KEYBOARD_NEIGHBOURS = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg",
    "y": "tugh", "u": "yijh", "i": "uojk", "o": "ipkl", "p": "ol",
    "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgcv",
    "g": "ftyhvb", "h": "gyujnb", "j": "huiknm", "k": "jiolm",
    "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}

COMMON_TLDS = ("com", "net", "org", "co", "io", "biz", "info", "us",
               "online", "site", "top", "xyz", "support", "secure")

# Words fraudsters bolt onto a brand to sound official.
AFFIX_WORDS = ("secure", "support", "billing", "payments", "invoice",
               "portal", "login", "verify", "official", "helpdesk")


@dataclass(frozen=True)
class Variant:
    """One generated lookalike domain and how it was derived."""
    domain: str
    technique: str


@dataclass
class VariantResult:
    """A variant plus whether it resolves in DNS."""
    variant: Variant
    resolves: bool
    addresses: list[str]


def split_domain(domain: str) -> tuple[str, str]:
    """Split ``name.tld`` into (name, tld). Multi-part TLDs keep last label."""
    domain = domain.strip().lower().removeprefix("www.").rstrip(".")
    if "." not in domain:
        return domain, "com"
    name, tld = domain.rsplit(".", 1)
    return name, tld


def generate_variants(domain: str, include_affixes: bool = True,
                      include_tld_swaps: bool = True) -> list[Variant]:
    """Generate lookalike variants of ``domain`` (excluding the original)."""
    name, tld = split_domain(domain)
    seen: dict[str, str] = {}

    def add(candidate_name: str, candidate_tld: str, technique: str) -> None:
        candidate = f"{candidate_name}.{candidate_tld}"
        if candidate != f"{name}.{tld}" and candidate not in seen:
            if candidate_name and all(c.isalnum() or c == "-" for c in candidate_name):
                seen[candidate] = technique

    # Omission: drop one character.
    for i in range(len(name)):
        add(name[:i] + name[i + 1:], tld, "omission")
    # Duplication: repeat one character.
    for i in range(len(name)):
        add(name[:i] + name[i] + name[i:], tld, "duplication")
    # Transposition: swap adjacent characters.
    for i in range(len(name) - 1):
        swapped = name[:i] + name[i + 1] + name[i] + name[i + 2:]
        add(swapped, tld, "transposition")
    # Homoglyph / visual substitution.
    for i, char in enumerate(name):
        for replacement in HOMOGLYPHS.get(char, []):
            add(name[:i] + replacement + name[i + 1:], tld, "homoglyph")
    # Keyboard-neighbour substitution.
    for i, char in enumerate(name):
        for replacement in KEYBOARD_NEIGHBOURS.get(char, ""):
            add(name[:i] + replacement + name[i + 1:], tld, "keyboard-typo")
    # Hyphen insertion and removal.
    for i in range(1, len(name)):
        if name[i] != "-" and name[i - 1] != "-":
            add(name[:i] + "-" + name[i:], tld, "hyphenation")
    if "-" in name:
        add(name.replace("-", ""), tld, "hyphen-removal")
    # TLD swaps.
    if include_tld_swaps:
        for other_tld in COMMON_TLDS:
            if other_tld != tld:
                add(name, other_tld, "tld-swap")
    # Official-sounding affixes.
    if include_affixes:
        for word in AFFIX_WORDS:
            add(f"{name}-{word}", tld, "affix")
            add(f"{word}-{name}", tld, "affix")
            add(f"{name}{word}", tld, "affix")

    return [Variant(domain=d, technique=t) for d, t in sorted(seen.items())]


def _default_resolver(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})


def check_variants(variants: list[Variant],
                   resolver: Optional[Callable[[str], list[str]]] = None
                   ) -> list[VariantResult]:
    """Check which variants resolve. Returns only the ones that do.

    A resolving lookalike is registered and pointed at a server — treat it
    as hostile until proven otherwise: monitor it, warn staff/customers,
    and consider a registrar/UDRP takedown.
    """
    resolve = resolver or _default_resolver
    live: list[VariantResult] = []
    for variant in variants:
        addresses = resolve(variant.domain)
        if addresses:
            live.append(VariantResult(variant, True, addresses))
    return live


def scan_domain(domain: str,
                resolver: Optional[Callable[[str], list[str]]] = None
                ) -> list[VariantResult]:
    """Generate variants of ``domain`` and return the ones that resolve."""
    return check_variants(generate_variants(domain), resolver=resolver)
