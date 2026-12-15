# lookalike.py — Line by Line: Finding the Domains Built to Impersonate You

I wrote this module because enforcing DMARC only stops forgery of your *exact* domain — so fraudsters register a near-copy instead. The Eftsure Cyber Brief for CFOs (Nov–Dec 2026) describes the pattern behind fake city invoices and supplier impersonation: `yourcompany-secure.com`, `yourcornpany.com`, or `yourcompany.co` sends the invoice, and a busy person reads what they expect to see. This module generates the plausible lookalikes of your domain and checks which ones actually resolve in DNS, so you find the dangerous ones before they are used against you.

The design splits cleanly in two: generation is pure, offline, and deterministic; checking touches the network and is injectable for tests. Learn to separate those two concerns in your own security tools and everything becomes easier to test and reason about.

## 1. The module docstring

```python
"""Lookalike (typosquat) domain generator and registration checker.

Fraudsters register domains that look like yours — ``yourcompany-secure.com``,
``yourcornpany.com``, ``yourcompany.co`` — and invoice your customers or your
own staff from them. ...
"""
```

I lead with the attack, not the algorithm. The three examples each teach a technique you will meet again in the code: an official-sounding affix (`-secure`), a visual substitution (`rn` read as `m` in `yourcornpany`), and a TLD swap (`.co` for `.com`). By the time you reach the generator, you already know what it is hunting.

The example in the docstring shows the two-step usage — `generate_variants` then `check_variants` — because the split is the API. Sometimes you only want the list (to feed a registrar watchlist or a mail-filter rule). Sometimes you want to know what is live right now. I give you both, plus `scan_domain` as the one-call convenience.

## 2. Imports

```python
from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable, Optional
```

That is the whole dependency list: `socket` for DNS resolution, `dataclass` for result types, typing names for contracts. Standard library only, as everywhere in this toolkit — a tool a small finance team can run on any machine with Python, with nothing to install and no supply chain to audit. When a module needs this little, keep it that way.

## 3. `HOMOGLYPHS` — letters that look alike

```python
HOMOGLYPHS = {
    "a": ["@"], "b": ["d"], "c": ["e", "o"], "d": ["b"], "e": ["c"],
    "g": ["q"], "h": ["n"], "i": ["l", "1"], "l": ["i", "1"], "m": ["rn", "n"],
    "n": ["m", "h"], "o": ["0"], "p": ["q"], "q": ["g", "p"], "r": ["n"],
    "s": ["5"], "t": ["f"], "u": ["v"], "v": ["u"], "w": ["vv"], "y": ["v"],
    "0": ["o"], "1": ["l", "i"],
}
```

A homoglyph is a character that looks like another on screen. This dictionary maps each character to the substitutions a fraudster might use. Read a few entries and the logic is clear: `i`, `l`, and `1` are nearly identical in many fonts; `o` and `0` swap freely; `m` can be faked by the two letters `rn` side by side, and `w` by `vv`. Those multi-character replacements are the most dangerous because the eye reads word shapes, not letters — `yourcornpany` passes a glance precisely because `rn` renders like `m` at small sizes.

Two honest notes. First, `"a": ["@"]` will never survive the validity filter later in the generator, because `@` is not legal in a domain label. I keep it in the table as documentation of the visual confusion, and the filter quietly drops it. If that bothers you, removing it changes nothing functionally. Second, this table covers Latin lookalikes only. True internationalised-domain attacks use characters from other scripts (a Cyrillic `а` that is pixel-identical to Latin `a`), which requires punycode handling I deliberately left out of this first version. Know the boundary: this module catches typosquats a human might type or misread, not full IDN homograph attacks. If your brand is a high-value target, extend the table and check punycode forms too.

I wrote the table as data, not code. Adding a confusion pair is a one-line edit with no logic to break, and a reviewer can audit the whole attack surface at a glance. Whenever knowledge can be a table instead of branches, make it a table.

## 4. `KEYBOARD_NEIGHBOURS` — fat-finger typos

```python
KEYBOARD_NEIGHBOURS = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", ...
    "a": "qwsz", "s": "awedxz", ...
}
```

This maps each key on a QWERTY keyboard to the keys physically beside it. Substituting a neighbour simulates the classic typo: intending `e` and hitting `w` or `r`. Fraudsters register these because people mistype addresses and land on a convincing copy — and because a mistyped *email* domain in a payment instruction looks plausible in a thread.

Notice the values are strings, not lists. Iterating a string yields its characters one at a time, which is exactly what the generator needs, and `"qeas"` is more compact and readable than `["q", "e", "a", "s"]`. Small representation choices like this keep data tables scannable. The layout is QWERTY; if your staff or customers predominantly use AZERTY or QWERTZ keyboards, redraw the table for that layout — the generator code does not care.

## 5. `COMMON_TLDS` and `AFFIX_WORDS`

```python
COMMON_TLDS = ("com", "net", "org", "co", "io", "biz", "info", "us",
               "online", "site", "top", "xyz", "support", "secure")

AFFIX_WORDS = ("secure", "support", "billing", "payments", "invoice",
               "portal", "login", "verify", "official", "helpdesk")
```

`COMMON_TLDS` lists the endings a lookalike might use instead of yours. The first entries are the familiar ones people misread or mistype (`.co` is the classic — one missing letter from `.com`). The later entries — `.online`, `.site`, `.top`, `.xyz`, `.support`, `.secure` — are cheap, lightly policed TLDs that show up disproportionately in phishing because registration is fast and inexpensive. A tuple, not a list, signals "fixed configuration, do not mutate at runtime."

`AFFIX_WORDS` is my favourite table in the module because it encodes social engineering, not typing. Fraudsters bolt official-sounding words onto a brand — `yourcompany-billing.com`, `secure-yourcompany.com`, `yourcompanyinvoice.com` — because the added word *increases* trust instead of decreasing it. A supplier bank-change email from `acme-payments.com` reads as the payments department, not as a stranger. Every word here is chosen from the vocabulary of payment fraud: billing, payments, invoice, portal, verify. If your organisation has its own vocabulary attackers might borrow — a product name, a department, a city name for a municipal supplier — add it here. This is the cheapest customisation with the highest payoff.

## 6. `Variant` and `VariantResult` — the result types

```python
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
```

`Variant` pairs a candidate domain with the technique that produced it. Recording the technique is not decoration: when you find a live lookalike, knowing it was an affix (`acme-billing.com`) versus a typo (`acrne.com`) tells you whether someone is actively impersonating your payments function or merely squatting a typo. Triage depends on that distinction.

`frozen=True` makes `Variant` immutable and hashable. A generated variant is a fact; nothing should edit it after creation, and immutability lets variants live in sets and serve as dictionary keys without surprise. I freeze value objects by default and only unfreeze when mutation is the point.

`VariantResult` wraps a variant with the outcome of checking it: whether it resolves, and to which addresses. The addresses matter for investigation — several lookalikes pointing at one IP address suggests one operator, and that IP is what you hand to a registrar, a host, or law enforcement. Composition (a result *has a* variant) beats inheritance here; each type stays small and honest.

## 7. `split_domain` — name and TLD, forgivingly

```python
def split_domain(domain: str) -> tuple[str, str]:
    """Split ``name.tld`` into (name, tld). Multi-part TLDs keep last label."""
    domain = domain.strip().lower().removeprefix("www.").rstrip(".")
    if "." not in domain:
        return domain, "com"
    name, tld = domain.rsplit(".", 1)
    return name, tld
```

Normalisation first, as in `email_auth.py`: strip whitespace, lowercase, drop a leading `www.`, drop a trailing dot. People paste whatever they have; the tool should cope. `removeprefix` removes the exact prefix `www.` — never use `lstrip("www.")` for this, because `lstrip` removes any of those *characters* and would corrupt a name like `wwwxyz.com`.

`rsplit(".", 1)` splits on the *last* dot only, so `mail.acme.com` becomes `("mail.acme", "com")`. That is a simplification I state in the docstring: multi-part public suffixes like `.co.uk` are not handled specially, so `acme.co.uk` splits as `("acme.co", "uk")` and variants will be generated around that. For a first-pass scanner this is acceptable, but if you operate under a multi-part suffix, this is the function to fix — ideally with a public-suffix list. I would rather document a known limitation than pretend it is not there.

If there is no dot at all, I assume `.com`. Someone who types just their brand name almost certainly means the `.com`, and generating variants is more useful than raising an error.

## 8. `generate_variants` — the engine

```python
def generate_variants(domain: str, include_affixes: bool = True,
                      include_tld_swaps: bool = True) -> list[Variant]:
    name, tld = split_domain(domain)
    seen: dict[str, str] = {}

    def add(candidate_name: str, candidate_tld: str, technique: str) -> None:
        candidate = f"{candidate_name}.{candidate_tld}"
        if candidate != f"{name}.{tld}" and candidate not in seen:
            if candidate_name and all(c.isalnum() or c == "-" for c in candidate_name):
                seen[candidate] = technique
```

The two boolean flags let callers narrow the search. Affixes and TLD swaps produce the most candidates; turning them off gives a quick typo-only scan. Defaults are `True` because the dangerous impersonations are usually affixes, and a scanner that misses them by default would give false comfort.

The inner `add` function is the gatekeeper, and it is the most important design choice in the module. Every technique below funnels candidates through this one place, which enforces three rules: never include the original domain (you are hunting impersonators, not yourself), never include a duplicate (the same candidate can arise from several techniques — `acme-secure.com` could be an affix or a hyphenation — and the first technique to claim it wins), and never include an invalid label (empty, or containing characters other than alphanumerics and hyphens). That last check is what silently drops the `@` homoglyph and any other impossible candidate. Centralising validation means each technique loop can be naive and short, because correctness lives in one auditable place. When you write generators, steal this pattern.

`seen` maps domain to technique. A dictionary gives me deduplication and technique-recording in one structure, with insertion order preserved. The nested function closes over `seen`, `name`, and `tld`, so the loops below stay one line each.

Now the techniques, in order:

```python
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
```

These three are the classic typing errors. Omission drops each character in turn (`acme` → `cme`, `ame`, `ace`, `acm`) using the slicing idiom `name[:i] + name[i+1:]` — everything before position `i`, plus everything after it. Duplication repeats a character (`aacme`, `accme`, …). Transposition swaps neighbours (`came`, `amce`, `acem`) — the error your brain makes when fingers outrun each other, and one the reading eye is especially bad at catching because all the right letters are present.

Note the loop bounds: transposition runs to `len(name) - 1` because the last character has no right-hand neighbour to swap with. Off-by-one errors live exactly here; the bound is the kind of detail to check when you write your own variant of this.

```python
    # Homoglyph / visual substitution.
    for i, char in enumerate(name):
        for replacement in HOMOGLYPHS.get(char, []):
            add(name[:i] + replacement + name[i + 1:], tld, "homoglyph")
    # Keyboard-neighbour substitution.
    for i, char in enumerate(name):
        for replacement in KEYBOARD_NEIGHBOURS.get(char, ""):
            add(name[:i] + replacement + name[i + 1:], tld, "keyboard-typo")
```

Both loops share one shape: for each position, for each replacement the table offers, splice the replacement in. `enumerate(name)` gives index and character together. `HOMOGLYPHS.get(char, [])` returns an empty list for characters with no lookalikes (digits like `2`, or a hyphen), so the inner loop simply does not run — no `if` needed. The keyboard version defaults to `""`, and iterating an empty string likewise does nothing. Matching the default's type to the value's type (list vs string) is what makes this work; it is a small idiom worth internalising.

Because replacements can be multi-character (`m` → `rn`), the splice `name[:i] + replacement + name[i+1:]` handles length changes naturally. String slicing does not care how long the inserted piece is. That is why I build candidates with slicing rather than mutating a list of characters.

```python
    # Hyphen insertion and removal.
    for i in range(1, len(name)):
        if name[i] != "-" and name[i - 1] != "-":
            add(name[:i] + "-" + name[i:], tld, "hyphenation")
    if "-" in name:
        add(name.replace("-", ""), tld, "hyphen-removal")
```

Hyphens are nearly invisible in a quick read and are the fraudster's friend: `acme-supplies.com` versus `acmesupplies.com` is a distinction nobody checks under time pressure. I insert a hyphen at every interior position — starting at `1`, because a leading hyphen is invalid and also visually obvious — skipping positions adjacent to an existing hyphen to avoid `--` candidates. And if your real name contains a hyphen, I generate the unhyphenated form, because that is the version an impersonator registers when you own the hyphenated one, and vice versa. Attackers exploit whichever form you did not register; this loop makes sure you at least know about both.

```python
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
```

TLD swaps keep your exact name under every other common ending. Affixes generate three forms per word: suffix with hyphen, prefix with hyphen, and fused (`acmebilling.com`) — all three read as official, and the fused form is the one most likely to slip past a mail filter looking for hyphens.

Finally, I return variants sorted by domain. Sorting makes output deterministic — the same input always produces byte-identical output — which matters for diffing scan results over time ("three new lookalikes appeared this week") and for tests that assert exact lists. Determinism is a feature in security tooling; protect it.

How many variants does this produce? For a five-letter name, roughly: 5 omissions + 5 duplications + 4 transpositions + a dozen homoglyphs + about 20 keyboard typos + 4 hyphenations + 13 TLD swaps + 30 affixes — around 90 candidates. That is deliberately a *plausible* set, not an exhaustive one. Exhaustive edit-distance generation explodes combinatorially and buries the dangerous names in noise. I would rather check 90 names a fraudster would actually register than 90,000 they would not.

## 9. `_default_resolver` — does it resolve?

```python
def _default_resolver(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})
```

`socket.getaddrinfo` asks the operating system's resolver for a domain's addresses. I pass `None` for the port (I do not care about a service, only existence) and `IPPROTO_TCP` to avoid duplicate entries per protocol. If the name does not resolve, `getaddrinfo` raises `socket.gaierror`; a malformed name can raise `UnicodeError`. Both become an empty list — the same "always return a list, never raise for lookup problems" contract as the DNS client in `email_auth.py`. Consistent contracts across a toolkit mean callers learn one behaviour.

`info[4][0]` digs the IP address out of each result tuple — `getaddrinfo` returns tuples of (family, type, protocol, canonical name, sockaddr), and the sockaddr's first element is the address. The set comprehension `{...}` deduplicates (a domain often returns the same address several times), and `sorted` keeps output deterministic.

Using the OS resolver means I inherit its configuration, caching, and any filtering your network applies. That is usually what you want — you see what your staff's machines would see. The trade-off: a lookalike that exists but has no A/AAAA record (for example, one set up only to *send* mail, with MX records but no web server) will not resolve here and will be missed. A mail-only impersonation domain is a real pattern in supplier fraud. If that threat matters to you, extend the resolver to also query MX and TXT records — the injectable-resolver design makes that a drop-in change.

## 10. `check_variants` and `scan_domain`

```python
def check_variants(variants: list[Variant],
                   resolver: Optional[Callable[[str], list[str]]] = None
                   ) -> list[VariantResult]:
    resolve = resolver or _default_resolver
    live: list[VariantResult] = []
    for variant in variants:
        addresses = resolve(variant.domain)
        if addresses:
            live.append(VariantResult(variant, True, addresses))
    return live
```

The resolver is injectable, exactly as in `email_auth.py`: tests pass a fake that pretends certain domains resolve, and the whole checking logic runs offline. In production, `resolver or _default_resolver` falls back to real DNS.

I return *only* the variants that resolve. This is a deliberate signal-to-noise decision. A list of 90 candidates, 87 of which do not exist, teaches people to ignore the report. A list of three live lookalikes demands action. The docstring says what that action is: treat a resolving lookalike as hostile until proven otherwise — monitor it, warn staff and customers, consider a registrar or UDRP takedown. A resolving lookalike is not proof of fraud (it might be a legitimate unrelated business, or your own defensive registration), but it is proof someone paid to register and point a name that imitates you. That deserves a human decision, every time.

Lookups run sequentially. Ninety DNS queries is seconds of work, and sequential querying is polite to resolvers and simple to reason about. If you scan many brands, parallelise with a thread pool — but keep the per-domain logic exactly as it is here.

```python
def scan_domain(domain: str,
                resolver: Optional[Callable[[str], list[str]]] = None
                ) -> list[VariantResult]:
    """Generate variants of ``domain`` and return the ones that resolve."""
    return check_variants(generate_variants(domain), resolver=resolver)
```

`scan_domain` is the one-call convenience: generate, then check. It exists because the common case should be one line. The two-step API remains available for anyone who needs the intermediate list. Good library design offers both the composed shortcut and the composable pieces.

## 11. How the pieces fit together

`scan_domain("acme.com")` normalises and splits the name, runs eight generation techniques through one validating gatekeeper, deduplicates and sorts roughly ninety candidates, resolves each in DNS, and returns only the live ones with their addresses and the technique that produced them.

The security reasoning: email authentication (the previous module) forces attackers off your exact domain, so they move to the nearest convincing alternative. This module enumerates that alternative space the way an attacker would — visual tricks, typos, official-sounding affixes, cheap TLDs — and tells you which parts of it are already occupied. Finding `acme-billing.com` resolving *before* it invoices your customers converts a fraud incident into a takedown request and a staff warning. That is the entire value: move the discovery earlier than the attack.

## Try it

```python
from esnak_payment_fraud.lookalike import generate_variants, scan_domain

variants = generate_variants("acme.com")
print(len(variants), "candidates")
for v in variants[:10]:
    print(v.domain, "—", v.technique)

# Live check (does real DNS lookups):
for result in scan_domain("acme.com"):
    print("LIVE:", result.variant.domain, result.variant.technique,
          result.addresses)

# Offline check with a fake resolver, as in the tests:
from esnak_payment_fraud.lookalike import check_variants
fake = lambda d: ["203.0.113.10"] if d == "acme-billing.com" else []
print(check_variants(variants, resolver=fake))
```

## What to change for your organisation

- **Add your own affix words.** Product names, department names, your city if you supply a municipality, and the words your invoices actually use. Attackers borrow your vocabulary; generate those combinations before they do.
- **Scan your suppliers, not just yourself.** The Ontario supplier bank-change pattern works by impersonating *them* to you. Run `scan_domain` on key vendors' domains and warn your accounts-payable team about anything live.
- **Check mail records too.** Extend the resolver to query MX/TXT so mail-only impersonation domains — no website, just the ability to send convincing invoices — are not missed.
- **Handle your real suffix.** If you operate under `.co.uk`, `.com.au`, or a similar multi-part suffix, fix `split_domain` with a public-suffix list so variants generate around the right name.
- **Register or monitor the worst ones.** For the handful of affix and TLD variants that would fool your own staff, defensive registration is cheap insurance. For the rest, schedule a weekly scan and alert on *newly* resolving names — change is the signal.
- **Feed results into your mail filter.** A live lookalike domain belongs on your gateway's blocklist and in a staff warning the same day you find it, not in a report nobody opens.
