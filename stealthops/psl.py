"""Public Suffix List (bundled snapshot, never fetched at runtime).

Finds the registrable domain of a hostname, including the PSL *private*
section, to answer "which domain is actually registered, and where?".

Two kinds of private suffix matter for registration lookups:

- Registry-operated second-level zones (CentralNic: com.de, us.com, uk.com,
  ...).  Names under them are sold like domains, with their own registry
  (CentralNic RDAP).  Querying the TLD registry instead (DENIC for .de,
  Verisign for .com) returns the *parent zone*, e.g. com.de, which silently
  describes the wrong domain.
- Platform suffixes (github.io, herokuapp.com, ...).  Subdomains there are
  not registered at all; the only registration is the platform's own domain.

The list is refreshed at release time:
    curl -fsSL https://publicsuffix.org/list/public_suffix_list.dat -o stealthops/resources/public_suffix_list.dat
"""

from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from pathlib import Path

# Private-section zones that are run as registries, with their RDAP base.
# CentralNic serves https://rdap.centralnic.com/<zone>/domain/<name> for
# each zone listed in its PSL block (verified live 2026-12-05).
_CENTRALNIC_ZONES = (
    "za.bz", "br.com", "cn.com", "de.com", "eu.com", "jpn.com", "mex.com", "ru.com", "sa.com",
    "uk.com", "us.com", "za.com", "com.de", "gb.net", "hu.net", "jp.net", "se.net", "uk.net",
    "ae.org", "com.se",
)
REGISTRY_ZONES: dict[str, str] = {zone: f"https://rdap.centralnic.com/{zone}/" for zone in _CENTRALNIC_ZONES}


@dataclass(frozen=True)
class SuffixInfo:
    host: str
    icann_suffix: str | None          # public suffix from the ICANN section (e.g. "de")
    icann_registrable: str | None     # e.g. "com.de" for acme.com.de
    private_suffix: str | None        # longest private-section suffix, if any (e.g. "com.de")
    private_registrable: str | None   # registrable under the private suffix (e.g. "acme.com.de")

    @property
    def registry_zone(self) -> str | None:
        """Private suffix that is itself a registry (CentralNic), else None."""
        return self.private_suffix if self.private_suffix in REGISTRY_ZONES else None

    @property
    def registration_domain(self) -> str | None:
        """The domain to look up in RDAP/WHOIS."""
        if self.registry_zone and self.private_registrable:
            return self.private_registrable
        return self.icann_registrable

    @property
    def platform_suffix(self) -> str | None:
        """Private suffix that is a hosting platform (not a registry), else None."""
        if self.private_suffix and not self.registry_zone and self.private_registrable:
            return self.private_suffix
        return None


_lock = threading.Lock()
_rules: tuple[dict[str, str], dict[str, str]] | None = None  # (icann, private): rule -> kind


def _list_path() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "resources" / "public_suffix_list.dat"


def _load() -> tuple[dict[str, str], dict[str, str]]:
    global _rules
    with _lock:
        if _rules is not None:
            return _rules
        icann: dict[str, str] = {}
        private: dict[str, str] = {}
        section = icann
        try:
            text = _list_path().read_text(encoding="utf-8")
        except OSError:
            text = ""
        for raw in text.splitlines():
            line = raw.strip()
            if "===BEGIN PRIVATE DOMAINS===" in line:
                section = private
                continue
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower()
            try:
                rule = rule.encode("idna").decode("ascii") if not rule.isascii() else rule
            except UnicodeError:
                pass
            if rule.startswith("!"):
                section[rule[1:]] = "exception"
            elif rule.startswith("*."):
                section[rule[2:]] = "wildcard"
            else:
                section.setdefault(rule, "normal")
        _rules = (icann, private)
        return _rules


def _suffix_len(labels: list[str], rules: dict[str, str]) -> int:
    """Number of labels in the longest matching public suffix (0 = no match)."""
    best = 0
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        kind = rules.get(candidate)
        n = len(labels) - i
        if kind == "exception":
            return n - 1  # the exception rule's name is registrable
        if kind == "normal":
            best = max(best, n)
        elif kind == "wildcard" and i > 0:
            best = max(best, n + 1)
    return best


def analyze(host: str) -> SuffixInfo:
    name = str(host or "").strip().strip(".").lower()
    if "://" in name:
        name = name.split("://", 1)[1]
    name = name.split("/", 1)[0].split(":", 1)[0]
    labels = [label for label in name.split(".") if label]
    icann, private = _load()
    if not labels:
        return SuffixInfo(name, None, None, None, None)

    n_icann = _suffix_len(labels, icann) or 1  # unknown TLD: treat the last label as the suffix
    icann_suffix = ".".join(labels[-n_icann:])
    icann_registrable = ".".join(labels[-(n_icann + 1):]) if len(labels) > n_icann else None

    n_private = _suffix_len(labels, private)
    private_suffix = private_registrable = None
    if n_private > n_icann:
        private_suffix = ".".join(labels[-n_private:])
        if len(labels) > n_private:
            private_registrable = ".".join(labels[-(n_private + 1):])
    return SuffixInfo(name, icann_suffix, icann_registrable, private_suffix, private_registrable)


def has_known_suffix(host: str) -> bool:
    """True when the host ends in a public suffix from the ICANN section (not merely 'some last label')."""
    labels = [label for label in str(host or "").strip(".").lower().split(".") if label]
    n = _suffix_len(labels, _load()[0]) if len(labels) >= 2 else 0
    return 0 < n < len(labels)


def registration_domain(host: str) -> str | None:
    return analyze(host).registration_domain
