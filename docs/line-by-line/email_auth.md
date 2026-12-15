# email_auth.py — Line by Line: Checking SPF, DKIM, and DMARC

I wrote this module because almost every payment-fraud story starts the same way: a message that looks like it came from someone you trust. In the Eftsure Cyber Brief for CFOs (Nov–Dec 2026), fake city invoices and supplier bank-change emails succeed when receivers cannot tell a real sender from a forged one. SPF, DKIM, and DMARC are the three DNS records that make that distinction possible, and this module looks them up for a domain, scores what it finds out of 100, and tells you exactly what to fix.

If you know basic Python but are new to security engineering, read this file top to bottom. I will explain the DNS wire format where it appears, and I will keep returning to one design decision: I built this with the standard library only, so you can run it anywhere Python runs, with nothing to install and nothing extra to trust.

## 1. The module docstring

```python
"""Email authentication checker: SPF, DKIM and DMARC.
...
DNS TXT lookups are done with a minimal DNS client built on the standard
library (UDP socket + struct), so no third-party package is required. A
custom ``resolver`` callable can be injected, which is how the tests run
offline.
"""
```

I put the *why* in the docstring, not just the *what*. A reader who opens this file during an incident should immediately understand three things: payment fraud usually starts with spoofed email, this module checks the three records that fight spoofing, and the DNS lookup is hand-rolled on purpose.

That last point matters. The obvious way to query DNS in Python is a third-party library such as dnspython. I avoided it for two reasons. First, a security tool that cannot run because a package is missing will not be run at all. Second, every dependency is code you must trust and patch. For three TXT lookups, a small, auditable client I control is the better trade — provided I write it carefully, which is what the next sections do.

The docstring also promises an injectable `resolver`. That is dependency injection in its simplest form: instead of hard-coding "always talk to the network," the checking logic accepts any callable that takes a name and returns TXT strings. Tests pass a fake resolver with canned records and run offline, deterministically, in milliseconds. Production code passes nothing and gets the real DNS client. I use this pattern across the toolkit because security logic should be testable without the internet.

## 2. Imports and shared constants

```python
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

Resolver = Callable[[str], list[str]]

COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "smtp", "mx",
)

_DNS_PORT = 53
_DEFAULT_DNS_SERVER = "8.8.8.8"
```

`from __future__ import annotations` makes type hints lazy strings. Practically, it lets me write modern hints like `list[str]` without worrying about evaluation order, and it costs nothing at runtime. I include it in every module for consistency.

`socket` gives me UDP networking; `struct` packs and unpacks binary data. Those two imports are the entire DNS client. `dataclass` and `field` will define my result types, and the `typing` names document the shapes moving through the code.

`Resolver = Callable[[str], list[str]]` is a type alias. It says: a resolver is any function that takes one string (a fully-qualified domain name) and returns a list of strings (its TXT records). Naming the contract once means every function signature that mentions `Resolver` is self-documenting. When you inject a fake in a test, this alias tells you exactly what shape your fake must have.

`COMMON_DKIM_SELECTORS` needs background. DKIM signs outgoing mail with a private key; the matching public key lives in DNS under `<selector>._domainkey.<domain>`. The selector is a label the sender chooses, so from outside I cannot know it for certain. I probe the names real providers commonly use — `google` for Google Workspace, `selector1`/`selector2` for Microsoft 365, `k1`/`k2` for Mailchimp-style senders, and so on. This is a heuristic, and I am honest about that in the failure message later: "not found under common selectors" is not the same as "DKIM is off." The caller can pass custom selectors when they know better.

The underscore-prefixed constants are module-private by convention. Port 53 is the standard DNS port. `8.8.8.8` is Google's public resolver; I chose a well-known public server as the default so the tool works even on a network whose local resolver filters or rewrites answers. You can pass a different server to `dns_txt_lookup` if your organisation requires its own resolver — and in a locked-down environment, you should.

## 3. `_encode_name` — turning a domain into DNS wire format

```python
def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii", "ignore")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"
```

DNS does not send names as dotted strings. On the wire, a name is a sequence of labels, each prefixed by its length in one byte, terminated by a zero byte. So `example.com` becomes `\x07example\x03com\x00`. That is exactly what this loop builds.

Line by line: `name.rstrip(".")` removes a trailing dot if the caller supplied a fully-qualified name like `example.com.`, because splitting that would produce an empty final label. `.split(".")` gives me the labels. Each label is encoded to ASCII bytes; `"ignore"` silently drops non-ASCII characters rather than crashing. I chose tolerance over strictness here because this is a diagnostic tool — a slightly mangled query that returns nothing is better than a traceback — though in a stricter tool I would reject internationalised names explicitly or handle punycode. `bytes([len(encoded)])` creates a one-byte length prefix; wrapping the integer in a list is how you build a `bytes` object from byte values in Python. Finally I append `b"\x00"`, the root label that ends every DNS name.

One limitation to know: a label longer than 255 bytes would overflow the single length byte. Real domain labels are capped at 63 characters, so this cannot happen for valid input. I did not add a guard because the input is a domain the operator typed, not attacker-controlled data — but if you ever expose this function to untrusted input, add one.

## 4. `_skip_name` — walking past a name in a response

```python
def _skip_name(packet: bytes, offset: int) -> int:
    """Return the offset just past a (possibly compressed) DNS name."""
    while True:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer
            return offset + 2
        offset += length + 1
```

Parsing a DNS response means walking a byte buffer with an offset cursor. Names appear in the question section and again in each answer, and I need to skip over them to reach the fields I care about.

The subtlety is name compression. To save space, DNS lets a name be replaced by a two-byte pointer to an earlier occurrence of the same name. A pointer is recognised by its top two bits being set: `length & 0xC0 == 0xC0`. The `&` is bitwise AND — it masks off everything except the top two bits and checks whether both are 1. If so, the name occupies exactly two bytes, so I return `offset + 2` without following the pointer, because I only need to skip it, not resolve it.

Otherwise, the byte is a label length: I jump `length + 1` bytes (the length byte plus the label). A zero byte ends the name, so I return `offset + 1`. The `while True` loop is safe in practice because every iteration either returns or advances the offset; a malformed packet eventually raises `IndexError`, which the caller catches. That is a deliberate pattern in this module: let the parser be simple, and catch structural errors at one boundary rather than checking bounds on every line.

## 5. `dns_txt_lookup` — the minimal DNS client

This is the heart of the module, so I will take it in pieces.

```python
def dns_txt_lookup(name: str, server: str = _DEFAULT_DNS_SERVER,
                   timeout: float = 4.0) -> list[str]:
    query_id = 0x4553  # arbitrary
    flags = 0x0100     # recursion desired
    header = struct.pack(">HHHHHH", query_id, flags, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", 16, 1)  # TXT, IN
    packet = header + question
```

Every DNS message starts with a 12-byte header: six 16-bit fields. The format string `">HHHHHH"` tells `struct.pack` how to lay them out. `>` means big-endian (network byte order — most significant byte first, which is what internet protocols use). Each `H` is an unsigned 16-bit integer. The six values are: a query ID, flags, then four counts — questions, answers, authority records, additional records. I send one question and zero of the rest.

`query_id = 0x4553` is arbitrary (those bytes happen to spell "ES"). In a full resolver, the ID matches responses to queries and adds a little spoofing resistance. Here I send one query and read one response, so a fixed ID is acceptable — but I flag this honestly: a production resolver should randomise the ID and verify it in the reply. For a diagnostic lookup of public records, the risk is low; for anything security-deciding, harden it.

`flags = 0x0100` sets one bit: RD, "recursion desired." It tells the server, "do the full lookup for me and give me the final answer," rather than referring me to other servers. Without it, a public resolver would not do the work I need.

The question section is the encoded name followed by two 16-bit fields: QTYPE and QCLASS. `16` is the record type code for TXT; `1` is the class IN (internet). These magic numbers are defined by the DNS standard, and the inline comment `# TXT, IN` is there so you do not have to memorise them.

```python
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, _DNS_PORT))
            response, _ = sock.recvfrom(4096)
    except OSError:
        return []
```

`AF_INET` means IPv4; `SOCK_DGRAM` means UDP — connectionless datagrams, which is how classic DNS works. The `with` block guarantees the socket closes even if an exception occurs. `settimeout(4.0)` is essential: UDP has no delivery guarantee, and without a timeout a lost packet would hang the tool forever. Four seconds is generous for DNS and short enough that a human does not give up on the tool.

`sendto` fires the packet at the server; `recvfrom(4096)` waits for one response datagram up to 4096 bytes. I discard the sender address into `_` because I do not validate it — again, acceptable for diagnostics, worth hardening for production.

The `except OSError: return []` is a design choice I want you to notice. Any network failure — timeout, unreachable host, refused — becomes an empty list, indistinguishable from "no records." For a scoring tool this fails in the safe direction: a domain I cannot verify scores as unprotected, which prompts investigation. The trade-off is that a network outage looks like missing records. If you build alerting on top of this, distinguish "lookup failed" from "lookup succeeded, nothing there."

```python
    if len(response) < 12:
        return []
    _rid, _rflags, qdcount, ancount, _ns, _ar = struct.unpack(
        ">HHHHHH", response[:12])
    offset = 12
```

Parsing mirrors building. A response shorter than the 12-byte header is garbage; bail out. `struct.unpack` with the same format string splits the header back into six integers. I only need `qdcount` (questions echoed back) and `ancount` (answers); the rest get underscore names to signal "present but unused." The cursor starts at byte 12, right after the header.

```python
    try:
        for _ in range(qdcount):
            offset = _skip_name(response, offset) + 4
        records: list[str] = []
        for _ in range(ancount):
            offset = _skip_name(response, offset)
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                ">HHIH", response[offset:offset + 10])
            offset += 10
            rdata = response[offset:offset + rdlength]
            offset += rdlength
```

First I skip the echoed question(s): a name plus 4 bytes (QTYPE and QCLASS). Then, for each answer record: skip its name (usually a compression pointer back to the question), then read the fixed 10-byte record header. The format `">HHIH"` is type (H), class (H), TTL (I — a 32-bit unsigned integer, because lifetimes can be large), and RDLENGTH (H), which tells me how many bytes of record data follow. I slice out `rdata` using that length and advance the cursor past it. Advancing *before* deciding whether I care about the record is important: it keeps the cursor correct even for record types I ignore, like A or CNAME records that may be mixed into the answer.

```python
            if rtype == 16 and rdata:  # TXT: one or more length-prefixed strings
                text, pos = "", 0
                while pos < len(rdata):
                    chunk_len = rdata[pos]
                    pos += 1
                    text += rdata[pos:pos + chunk_len].decode(
                        "utf-8", "replace")
                    pos += chunk_len
                records.append(text)
        return records
    except (IndexError, struct.error):
        return []
```

TXT record data is not one plain string. It is one or more character-strings, each prefixed by a length byte, because a single string is capped at 255 bytes and SPF/DKIM records are often longer. So I walk `rdata` chunk by chunk, decoding each as UTF-8 and concatenating. `"replace"` means invalid bytes become the replacement character instead of raising — again, tolerance in a diagnostic tool. This concatenation step is the line most hand-rolled DNS parsers get wrong; if you skip it, long DKIM keys come back truncated and your checks fail mysteriously.

The outer `except (IndexError, struct.error): return []` catches truncated or malformed packets at one boundary. Combined with the earlier guards, the contract of this function is simple and total: it always returns a list of strings, never raises for network or parsing problems. Callers never need a try/except around it. That kind of boring, predictable contract is what I want from infrastructure code.

What this client does *not* do, deliberately: TCP fallback for large responses, DNSSEC validation, EDNS, retries, or response authentication. It is a TXT lookup for a report, not a resolver. Know the boundary of your tools.

## 6. `Finding` — one check result

```python
@dataclass
class Finding:
    """One check result: what was found, its severity, and the fix."""
    check: str
    status: str            # "pass", "warn" or "fail"
    detail: str
    remediation: str = ""
```

A `@dataclass` generates `__init__`, `__repr__`, and equality from the field declarations, so I write the shape once and get a clean container. Each finding names the check (`"SPF"`, `"DKIM"`, or `"DMARC"`), a status, a human-readable detail, and — critically — a remediation. I made remediation a first-class field because a finding without a fix is just anxiety. The person reading this report is often not a DNS specialist; "No DMARC record found" must be followed by the exact record to publish.

`status` is a plain string with a comment listing the three values. An `Enum` would be stricter, and in `vendor_verification.py` I do use one where invalid states would be dangerous. Here, strings keep the report trivially serialisable to JSON and readable in logs, and the values are only ever produced inside this module. That is the judgement call: strictness where it prevents harm, simplicity where it does not.

## 7. `EmailAuthReport` — scoring and presentation

```python
@dataclass
class EmailAuthReport:
    domain: str
    findings: list[Finding] = field(default_factory=list)
    spf_record: Optional[str] = None
    dmarc_record: Optional[str] = None
    dkim_selectors_found: list[str] = field(default_factory=list)
```

The report carries the domain, the findings, and the raw records found. Keeping the raw SPF and DMARC strings matters for auditability: a reviewer can see *exactly* what was in DNS, not just my interpretation of it.

`field(default_factory=list)` is a Python detail worth learning properly. Writing `findings: list[Finding] = []` in a dataclass would share one list across every report instance — the classic mutable-default bug — so dataclasses actually forbid it. `default_factory=list` calls `list()` fresh for each new report. Whenever a dataclass field defaults to a list, dict, or set, this is the pattern.

```python
    @property
    def score(self) -> int:
        """0-100 score: SPF 30, DKIM 30, DMARC 40 (policy-weighted)."""
        points = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
        weights = {"SPF": 30, "DKIM": 30, "DMARC": 40}
        total = 0.0
        for finding in self.findings:
            total += weights.get(finding.check, 0) * points[finding.status]
        return int(round(total))
```

`@property` lets callers write `report.score` instead of `report.score()`, which reads naturally for a derived value. The score is computed on access rather than stored, so it can never disagree with the findings list.

The weights encode a security opinion: DMARC is worth 40, SPF and DKIM 30 each. Why? SPF and DKIM are *mechanisms* — they say which servers may send and whether a message was signed. DMARC is the *policy* layer that tells receivers what to do when those checks fail and where to send reports. A domain with SPF and DKIM but no DMARC still lets a forger's mail land in inboxes, because nothing instructs the receiver to reject it. Policy is where protection becomes enforcement, so policy carries the most weight. A `warn` earns half points: partial protection is real but incomplete, and the score should say so.

`weights.get(finding.check, 0)` means an unknown check contributes zero rather than crashing — forward-compatible if I add checks later. `points[finding.status]` uses direct indexing instead, because an unknown status *is* a programming error and should fail loudly. Notice the asymmetry; it is intentional.

```python
    @property
    def grade(self) -> str:
        score = self.score
        if score >= 90: return "A"
        if score >= 75: return "B"
        if score >= 55: return "C"
        if score >= 35: return "D"
        return "F"
```

Grades exist because executives do not act on "73/100" the way they act on "we have a C." The thresholds are judgement, not science: 90+ means all three controls are essentially enforced; below 35 means you are effectively unprotected. I compute `self.score` once into a local rather than re-deriving it in every branch — a small clarity and efficiency habit.

```python
    def summary(self) -> str:
        lines = [f"Email authentication for {self.domain}: "
                 f"{self.score}/100 (grade {self.grade})"]
        for finding in self.findings:
            mark = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}[finding.status]
            lines.append(f"  [{mark}] {finding.check}: {finding.detail}")
            if finding.remediation and finding.status != "pass":
                lines.append(f"         Fix: {finding.remediation}")
        return "\n".join(lines)
```

`summary()` renders the report as plain text for a terminal, an email, or a log. I build a list of lines and `"\n".join` them at the end rather than concatenating strings in the loop — cleaner and faster. Remediation lines print only for non-pass findings, because telling someone how to fix a passing check is noise. The dictionary lookup for `mark` maps internal status to display text in one expression.

## 8. `_check_spf` — is the sender list real and strict?

```python
def _check_spf(domain: str, resolver: Resolver, report: EmailAuthReport) -> None:
    records = [r for r in resolver(domain) if r.lower().startswith("v=spf1")]
```

SPF lives in a TXT record at the domain itself, starting with `v=spf1`. A domain's TXT records also hold verification strings for various services, so I filter: keep only records that start with the SPF version tag, case-insensitively. The leading underscore in the function name marks it private — callers use `check_domain`, not these pieces.

The function mutates `report` and returns `None`. I chose this "fill in the report" style over returning findings because each check also records raw data (the record text, the selectors found) onto the report. One mutable accumulator, three checks appending to it — simple and easy to follow.

```python
    if not records:
        report.findings.append(Finding(
            "SPF", "fail", "No SPF record found.",
            "Publish a TXT record such as: v=spf1 include:_spf.google.com -all "
            "(list every service that sends mail for you, end with -all)."))
        return
```

No SPF is a hard fail, and the remediation gives a concrete example record. Notice the early `return`: once I know there is nothing to analyse, I stop. Flat code with early returns beats nested if/else pyramids.

```python
    record = records[0]
    report.spf_record = record
    if len(records) > 1:
        report.findings.append(Finding(
            "SPF", "fail", f"{len(records)} SPF records found; receivers may "
            "reject all of them (PermError).",
            "Merge them into a single v=spf1 record."))
```

This branch catches a mistake I see constantly: two SPF records. The SPF standard says a domain must have exactly one; receivers that find two may treat both as a permanent error, leaving the domain unprotected while the owner believes they are covered. Failing loudly here is the whole point of the tool.

```python
    elif record.strip().endswith("-all"):
        ... "pass" ...
    elif record.strip().endswith("~all"):
        ... "warn" ... "Move to -all once you are sure every sender is listed."
    elif "+all" in record:
        ... "fail" ... "SPF ends in +all, which authorises anyone"
    else:
        ... "warn" ... "End the record with -all."
```

The ending of an SPF record is its verdict for senders not listed: `-all` means "reject everyone else" (hard fail — pass), `~all` means "treat everyone else with suspicion" (soft fail — warn, because forged mail may still be delivered), and `+all` means "anyone may send as us," which is worse than no record at all because it actively authorises forgery — a fail. The `else` catches records with no clear `all` mechanism, which default to neutral and protect nothing.

Order matters in this chain. I check `-all` and `~all` with `endswith` before checking `+all` with `in`, because `+all` is so dangerous I want to catch it anywhere in the record, while the good endings should be the final mechanism. Think about what each branch *means* for an attacker, not just what it matches.

## 9. `_check_dkim` — is mail cryptographically signed?

```python
def _check_dkim(domain, resolver, report, selectors):
    found = []
    for selector in selectors:
        records = resolver(f"{selector}._domainkey.{domain}")
        if any("v=DKIM1" in r or "p=" in r for r in records):
            found.append(selector)
    report.dkim_selectors_found = found
```

For each candidate selector, I query `<selector>._domainkey.<domain>` and look for a DKIM key record: either the version tag `v=DKIM1` or a `p=` public-key parameter. I accept either because the version tag is technically optional in the standard and some providers omit it; requiring both would produce false failures. `any(...)` with a generator expression stops at the first match — I only need to know a key exists, not read them all.

Twelve selectors means twelve DNS lookups. Sequentially, at worst that is twelve timeouts. For an interactive report this is acceptable, and it keeps the code simple and the query pattern gentle on resolvers. If you scan thousands of domains, parallelise — but measure first.

```python
    if found:
        ... "pass", f"DKIM key(s) found for selector(s): {', '.join(found)}."
    else:
        ... "fail",
            "No DKIM key found under common selectors (...).",
            "Enable DKIM signing in your mail provider and publish the "
            "selector TXT record it gives you. If you use a custom selector, "
            "re-run with selectors=[your_selector]."
```

The failure message is carefully worded. It does not claim DKIM is disabled — it says no key was found *under common selectors*, and tells the operator how to re-run with their real selector. Honest uncertainty in security tooling prevents both false panic and false confidence. A published key also does not prove the provider is actually signing; it proves the key exists. Full verification requires sending a test message and inspecting its headers, which is beyond a DNS check — know what your check does and does not prove.

## 10. `_check_dmarc` — is there a policy, and is it enforced?

```python
def _check_dmarc(domain, resolver, report):
    records = [r for r in resolver(f"_dmarc.{domain}")
               if r.lower().startswith("v=dmarc1")]
    if not records:
        ... "fail", "No DMARC record found.",
            "Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@"
            f"{domain} — review reports, then tighten to p=quarantine, "
            "then p=reject."
        return
```

DMARC lives at the fixed name `_dmarc.<domain>`. The remediation teaches the safe rollout I recommend to every organisation: start at `p=none` (monitor only) with an `rua` reporting address, read the aggregate reports to discover legitimate senders you forgot, then tighten to `p=quarantine` (spam folder), then `p=reject` (refuse delivery). Jumping straight to `p=reject` without reports is how you block your own invoicing system. The fix text encodes operational wisdom, not just syntax.

```python
    record = records[0]
    report.dmarc_record = record
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    policy = tags.get("p", "none")
```

A DMARC record is semicolon-separated `key=value` tags: `v=DMARC1; p=reject; rua=mailto:...`. I parse it into a dictionary. `split("=", 1)` splits on the *first* equals sign only, because values like `mailto:` addresses can contain `=` in principle. Keys and values are stripped and lowercased so `P=Reject` and `p=reject` behave identically — DNS operators type these by hand, and the checker should be forgiving. If `p` is missing, the standard says treat it as `none`, so `tags.get("p", "none")` mirrors the spec.

```python
    if policy == "reject":
        status, detail = "pass", f"DMARC enforced at p=reject: {record}"
        fix = ""
    elif policy == "quarantine":
        status, detail = "warn", ...
        fix = "Move to p=reject once reports show no legitimate mail failing."
    else:
        status, detail = "warn", f"DMARC monitor-only (p=none): {record}"
        fix = "p=none stops nothing. Review the aggregate reports, then ..."
```

Only `p=reject` passes. `p=quarantine` and `p=none` both warn, for different reasons stated in their messages: quarantine still delivers forged mail to a folder someone might open; `p=none` is pure observation and, as I say plainly in the fix text, stops nothing. I have seen organisations celebrate "we have DMARC" while sitting at `p=none` for years. The warn exists to break that complacency.

```python
    if "rua" not in tags:
        detail += " No rua reporting address."
        fix = (fix + " Add rua=mailto:dmarc@" + domain +
               " so you receive aggregate reports.").strip()
        if status == "pass":
            status = "warn"
    report.findings.append(Finding("DMARC", status, detail, fix))
```

Without an `rua` address, you get no aggregate reports, which means you are flying blind about who sends as your domain — including attackers probing you. I downgrade even a `p=reject` pass to warn when reporting is missing. Enforcement without visibility decays: a new legitimate sender appears, gets rejected, and nobody sees why. The `.strip()` cleans up the leading space when `fix` was empty. Small polish, but reports people trust are reports that read cleanly.

## 11. `check_domain` — the public entry point

```python
def check_domain(domain: str, resolver: Optional[Resolver] = None,
                 selectors: Iterable[str] = COMMON_DKIM_SELECTORS
                 ) -> EmailAuthReport:
    domain = domain.strip().lower().removeprefix("www.").rstrip(".")
    resolve = resolver or dns_txt_lookup
    report = EmailAuthReport(domain=domain)
    _check_spf(domain, resolve, report)
    _check_dkim(domain, resolve, report, selectors)
    _check_dmarc(domain, resolve, report)
    return report
```

This is the one function most callers use. First, normalisation: strip whitespace, lowercase (DNS is case-insensitive), remove a leading `www.` (people paste website addresses; mail records live on the bare domain), and remove a trailing dot. `removeprefix` is the right tool here — unlike `lstrip("www.")`, which would eat individual characters and mangle a domain like `wwwxyz.com`. That is a classic Python bug; learn the difference.

`resolve = resolver or dns_txt_lookup` picks the injected resolver or falls back to the real DNS client. Then I create an empty report and run the three checks in a fixed order — SPF, DKIM, DMARC — so summaries always read consistently. Each check appends its finding; the report accumulates the full picture; I return it.

Note what is *not* here: no printing, no file writing, no exiting. This function computes and returns. Presentation (`summary()`) and policy (what score triggers an alert) belong to the caller. Keeping computation separate from I/O is what makes the module reusable in a CLI, a web dashboard, or a scheduled job without modification.

## 12. How the pieces fit together

A call to `check_domain("example.com")` flows like this: normalise the name, choose a resolver, then run three independent checks against DNS — one TXT query for SPF, up to twelve for DKIM selectors, one for DMARC. Each check appends a `Finding` with a status and a fix. The report derives a weighted score and grade from the findings on demand, and `summary()` renders it for humans.

The security reasoning, in one paragraph: SPF limits *where* mail may come from, DKIM proves a message was signed by the domain's key and not altered, and DMARC tells receivers what to do when those checks fail and reports back to you. Any one alone has gaps — SPF breaks with forwarding, DKIM does not stop a lookalike domain, DMARC needs the other two to evaluate. Together, enforced at `p=reject`, they make exact-domain spoofing fail delivery. That does not stop a fraudster registering a lookalike domain — that is what `lookalike.py` is for — but it closes the cheapest and most convincing forgery path.

## Try it

```python
from esnak_payment_fraud.email_auth import check_domain

report = check_domain("example.com")
print(report.summary())
print(report.score, report.grade)

# Offline, with a fake resolver (this is how the tests run):
records = {
    "example.com": ["v=spf1 include:_spf.google.com -all"],
    "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIGfMA0..."],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
}
offline = check_domain("example.com", resolver=lambda name: records.get(name, []))
print(offline.summary())   # expect 100/100, grade A
```

## What to change for your organisation

- **Use your real DKIM selectors.** Ask your mail provider (or inspect a received message's `DKIM-Signature` header for the `s=` value) and pass `selectors=[...]` so the DKIM check is authoritative rather than a probe.
- **Point at your own resolver if policy requires it.** Pass a custom `resolver` that calls `dns_txt_lookup(name, server="your.resolver.ip")`, especially if outbound DNS to public servers is blocked.
- **Harden before you automate decisions.** If a score will ever block mail or payments automatically, randomise and verify the DNS query ID, check the response source, and distinguish "lookup failed" from "no record" instead of returning `[]` for both.
- **Schedule it and alert on change.** Run `check_domain` weekly for your domain and your key suppliers' domains. A score that drops — a record edited, a policy loosened to `p=none` — is a change worth a human look, because attackers and well-meaning admins both edit DNS.
- **Treat a good score as a floor, not a guarantee.** Enforced DMARC stops exact-domain spoofing. It does nothing against lookalike domains, compromised mailboxes, or a convincing voice on a call. Pair this check with the lookalike scanner, the vendor verification workflow, and the payment policy in the rest of this toolkit.
