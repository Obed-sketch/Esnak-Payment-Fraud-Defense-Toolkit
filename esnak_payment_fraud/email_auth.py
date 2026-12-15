"""Email authentication checker: SPF, DKIM and DMARC.

Payment fraud usually starts with a spoofed or lookalike email. SPF, DKIM
and DMARC are the three DNS records that let receivers tell a real message
from a forged one. This module looks them up and scores what it finds.

DNS TXT lookups are done with a minimal DNS client built on the standard
library (UDP socket + struct), so no third-party package is required. A
custom ``resolver`` callable can be injected, which is how the tests run
offline.

Example:
    >>> report = check_domain("example.com")
    >>> print(report.score, report.grade)
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

# A resolver takes a fully-qualified name and returns its TXT records.
Resolver = Callable[[str], list[str]]

COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "smtp", "mx",
)

_DNS_PORT = 53
_DEFAULT_DNS_SERVER = "8.8.8.8"


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii", "ignore")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _skip_name(packet: bytes, offset: int) -> int:
    """Return the offset just past a (possibly compressed) DNS name."""
    while True:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer
            return offset + 2
        offset += length + 1


def dns_txt_lookup(name: str, server: str = _DEFAULT_DNS_SERVER,
                   timeout: float = 4.0) -> list[str]:
    """Look up TXT records for ``name`` using a minimal stdlib DNS client.

    Returns a list of TXT strings (empty if none / on any network error).
    """
    query_id = 0x4553  # arbitrary
    flags = 0x0100     # recursion desired
    header = struct.pack(">HHHHHH", query_id, flags, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", 16, 1)  # TXT, IN
    packet = header + question
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, _DNS_PORT))
            response, _ = sock.recvfrom(4096)
    except OSError:
        return []

    if len(response) < 12:
        return []
    _rid, _rflags, qdcount, ancount, _ns, _ar = struct.unpack(
        ">HHHHHH", response[:12])
    offset = 12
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


@dataclass
class Finding:
    """One check result: what was found, its severity, and the fix."""
    check: str
    status: str            # "pass", "warn" or "fail"
    detail: str
    remediation: str = ""


@dataclass
class EmailAuthReport:
    """Scored SPF/DKIM/DMARC report for one domain."""
    domain: str
    findings: list[Finding] = field(default_factory=list)
    spf_record: Optional[str] = None
    dmarc_record: Optional[str] = None
    dkim_selectors_found: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100 score: SPF 30, DKIM 30, DMARC 40 (policy-weighted)."""
        points = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
        weights = {"SPF": 30, "DKIM": 30, "DMARC": 40}
        total = 0.0
        for finding in self.findings:
            total += weights.get(finding.check, 0) * points[finding.status]
        return int(round(total))

    @property
    def grade(self) -> str:
        score = self.score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 55:
            return "C"
        if score >= 35:
            return "D"
        return "F"

    def summary(self) -> str:
        lines = [f"Email authentication for {self.domain}: "
                 f"{self.score}/100 (grade {self.grade})"]
        for finding in self.findings:
            mark = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}[finding.status]
            lines.append(f"  [{mark}] {finding.check}: {finding.detail}")
            if finding.remediation and finding.status != "pass":
                lines.append(f"         Fix: {finding.remediation}")
        return "\n".join(lines)


def _check_spf(domain: str, resolver: Resolver, report: EmailAuthReport) -> None:
    records = [r for r in resolver(domain) if r.lower().startswith("v=spf1")]
    if not records:
        report.findings.append(Finding(
            "SPF", "fail", "No SPF record found.",
            "Publish a TXT record such as: v=spf1 include:_spf.google.com -all "
            "(list every service that sends mail for you, end with -all)."))
        return
    record = records[0]
    report.spf_record = record
    if len(records) > 1:
        report.findings.append(Finding(
            "SPF", "fail", f"{len(records)} SPF records found; receivers may "
            "reject all of them (PermError).",
            "Merge them into a single v=spf1 record."))
    elif record.strip().endswith("-all"):
        report.findings.append(Finding(
            "SPF", "pass", f"SPF present with hard fail (-all): {record}"))
    elif record.strip().endswith("~all"):
        report.findings.append(Finding(
            "SPF", "warn", f"SPF present but soft fail (~all): {record}",
            "Move to -all once you are sure every sender is listed."))
    elif "+all" in record:
        report.findings.append(Finding(
            "SPF", "fail", f"SPF ends in +all, which authorises anyone: {record}",
            "Replace +all with -all and list only your real senders."))
    else:
        report.findings.append(Finding(
            "SPF", "warn", f"SPF present without a clear all mechanism: {record}",
            "End the record with -all."))


def _check_dkim(domain: str, resolver: Resolver, report: EmailAuthReport,
                selectors: Iterable[str]) -> None:
    found = []
    for selector in selectors:
        records = resolver(f"{selector}._domainkey.{domain}")
        if any("v=DKIM1" in r or "p=" in r for r in records):
            found.append(selector)
    report.dkim_selectors_found = found
    if found:
        report.findings.append(Finding(
            "DKIM", "pass",
            f"DKIM key(s) found for selector(s): {', '.join(found)}."))
    else:
        report.findings.append(Finding(
            "DKIM", "fail",
            "No DKIM key found under common selectors "
            f"({', '.join(list(selectors)[:6])}, ...).",
            "Enable DKIM signing in your mail provider and publish the "
            "selector TXT record it gives you. If you use a custom selector, "
            "re-run with selectors=[your_selector]."))


def _check_dmarc(domain: str, resolver: Resolver, report: EmailAuthReport) -> None:
    records = [r for r in resolver(f"_dmarc.{domain}")
               if r.lower().startswith("v=dmarc1")]
    if not records:
        report.findings.append(Finding(
            "DMARC", "fail", "No DMARC record found.",
            "Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@"
            f"{domain} — review reports, then tighten to p=quarantine, "
            "then p=reject."))
        return
    record = records[0]
    report.dmarc_record = record
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.strip().split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    policy = tags.get("p", "none")
    if policy == "reject":
        status, detail = "pass", f"DMARC enforced at p=reject: {record}"
        fix = ""
    elif policy == "quarantine":
        status, detail = "warn", f"DMARC at p=quarantine: {record}"
        fix = "Move to p=reject once reports show no legitimate mail failing."
    else:
        status, detail = "warn", f"DMARC monitor-only (p=none): {record}"
        fix = ("p=none stops nothing. Review the aggregate reports, then "
               "tighten to p=quarantine and finally p=reject.")
    if "rua" not in tags:
        detail += " No rua reporting address."
        fix = (fix + " Add rua=mailto:dmarc@" + domain +
               " so you receive aggregate reports.").strip()
        if status == "pass":
            status = "warn"
    report.findings.append(Finding("DMARC", status, detail, fix))


def check_domain(domain: str, resolver: Optional[Resolver] = None,
                 selectors: Iterable[str] = COMMON_DKIM_SELECTORS
                 ) -> EmailAuthReport:
    """Check SPF, DKIM and DMARC for ``domain`` and return a scored report."""
    domain = domain.strip().lower().removeprefix("www.").rstrip(".")
    resolve = resolver or dns_txt_lookup
    report = EmailAuthReport(domain=domain)
    _check_spf(domain, resolve, report)
    _check_dkim(domain, resolve, report, selectors)
    _check_dmarc(domain, resolve, report)
    return report
