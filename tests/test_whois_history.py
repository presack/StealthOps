"""whois_history / whois_history_bulk: VirusTotal historical WHOIS (synthetic records only).

The record shape follows VirusTotal's answer as checked on public domains (2026-12-17): attributes
first_seen_date / last_updated / registrar_name / whois_map, values merged with " | ", registry-only
records without contacts, contact values replaced by 16-hex keyed hashes, e-mails "<hash>s@<domain>".
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import make_response
from stealthops import whois_history as wh
from stealthops.service.registration import privacy_service_name

DOMAIN = "evil-target.example"
REG_A = ("Example Registrar, LLC | EXAMPLE REGISTRAR LLC", "9999")
REG_B = ("Other Registrar Inc.", "9998")
ORG_HASH = "aaaa1111bbbb2222"
EMAIL_HASH = "cccc3333dddd4444"
PLACEHOLDER = "3432650ec337c945"  # a VirusTotal redaction-placeholder hash (public, any domain)


def _epoch(day: str) -> int:
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def record(day: str, registrar=REG_A, created="2024-03-01T10:00:00Z", ns=("ns1.relay.example.com",
           "ns2.relay.example.com"), full=True, org=ORG_HASH, email=f"{EMAIL_HASH}s@new-home.example.com",
           extra: dict | None = None) -> dict:
    wmap = {
        "Domain Name": f"{DOMAIN.upper()} | {DOMAIN}",
        "Registrar": registrar[0], "Registrar IANA ID": registrar[1],
        "Creation Date": created, "Registry Expiry Date": "2027-03-01T10:00:00Z",
        "Updated Date": f"{day}T00:00:00Z",
        "Name Server": " | ".join([n.upper() for n in ns] + list(ns) + [""]),
        "Domain Status": "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
        "DNSSEC": "unsigned",
    }
    if full:
        wmap.update({
            "Registrant Organization": org, "Registrant Email": email,
            "Registrant Name": PLACEHOLDER, "Registrant Street": PLACEHOLDER, "Registrant City": PLACEHOLDER,
            "Registrant State/Province": "eeee5555ffff6666", "Registrant Country": "DM",
            "Admin Organization": org,
        })
    wmap.update(extra or {})
    return {"type": "whois", "id": f"id-{day}", "attributes": {
        "first_seen_date": _epoch(day), "last_updated": _epoch(day), "registrar_name": registrar[0],
        "whois_map": wmap}}


class _Vt:
    """Fake /domains/{d}/historical_whois: newest first, cursor paging by index."""

    def __init__(self, netjail, records: dict[str, list[dict]] | list[dict], status: int = 200) -> None:  # noqa: ANN001
        self.records = records if isinstance(records, dict) else {DOMAIN: records}
        self.status = status
        netjail.responder = self

    def __call__(self, method, url, kw):  # noqa: ANN001
        parsed = urlparse(url)
        assert parsed.hostname == "www.virustotal.com" and parsed.path.endswith("/historical_whois")
        domain = parsed.path.split("/")[-2]
        if self.status != 200:
            return make_response(url, self.status, {"error": {"code": "NotFoundError"}})
        params = kw.get("params") or {}
        q = parse_qs(parsed.query)
        limit = int(params.get("limit") or q.get("limit", ["40"])[0])
        start = int(params.get("cursor") or q.get("cursor", ["0"])[0])
        rows = sorted(self.records.get(domain, []), key=lambda r: -r["attributes"]["first_seen_date"])
        page = rows[start:start + limit]
        meta: dict = {"count": len(rows)}
        if start + limit < len(rows):
            meta["cursor"] = str(start + limit)
        return make_response(url, 200, {"data": page, "meta": meta, "links": {"self": url}})


@pytest.fixture
def vt_fast(monkeypatch):  # noqa: ANN001
    monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=500,minute=100")


# ---------------------------------------------------------------------------- normalizer

class TestSnapshot:
    def test_fields_variants_and_views(self):
        snap = wh.from_vt(record("2025-01-10", created="2024-03-01T06:00:00.00Z | 2024-03-01T10:00:00Z")["attributes"])
        assert snap["view"] == "registrar" and snap["iana_id"] == "9999"
        assert snap["registrar"] == "Example Registrar, LLC" and snap["registrar_variants"] == ["EXAMPLE REGISTRAR LLC"]
        assert snap["created"] == "2024-03-01" and snap["expires"] == "2027-03-01"
        assert snap["name_servers"] == ["ns1.relay.example.com", "ns2.relay.example.com"]
        assert snap["status"] == ["clientTransferProhibited"] and snap["seen"].startswith("2025-01-10")
        thin = wh.from_vt(record("2025-01-11", full=False)["attributes"])
        assert thin["view"] == "registry" and thin["contacts"] == {}
        assert wh.from_vt({"first_seen_date": 1, "whois_map": {}}) is None

    def test_creation_tie_goes_to_registry_value(self):
        snap = wh.from_vt(record("2025-01-10", created="2001-04-17T10:00:00+0000 | 2024-03-01T10:00:00Z")["attributes"])
        assert snap["created"] == "2024-03-01" and snap["creation_dates"] == ["2001-04-17", "2024-03-01"]

    def test_hashes_placeholders_and_weak_fields(self):
        snap = wh.from_vt(record("2025-01-10")["attributes"])
        reg = snap["contacts"]["registrant"]
        assert reg["organization"] == {"value": ORG_HASH, "vt_hashed": True, "hash": ORG_HASH}
        assert reg["email"]["hash"] == EMAIL_HASH and reg["email"]["email_domain"] == "new-home.example.com"
        assert reg["state"]["weak_pivot"] is True and reg["country"]["value"] == "DM"
        # The placeholder hash (known, and under three field names) is never a value.
        assert {"name", "street", "city"} <= set(snap["redacted_fields"]["registrant"])
        assert snap["registrant_email_domain"] == "new-home.example.com" and snap["privacy"] is None
        # The same organization for registrant and admin is one field name: not a placeholder.
        assert snap["contacts"]["admin"]["organization"]["value"] == ORG_HASH

    def test_repeated_unknown_hash_and_domainless_email_are_placeholders(self):
        rep = "9999aaaa9999aaaa"
        rec = record("2025-01-10", email="1234abcd1234abcds@", extra={
            "Registrant Name": rep, "Registrant Street": rep, "Registrant Phone": rep,
            "Tech Name": "REDACTED FOR PRIVACY"})
        snap = wh.from_vt(rec["attributes"])
        assert {"name", "street", "phone", "email"} <= set(snap["redacted_fields"]["registrant"])
        assert snap["redacted_fields"]["tech"] == ["name"] and snap["registrant_email_domain"] is None

    def test_privacy_service_flags_values(self):
        rec = record("2025-01-10", org="Privacy service provided by Withheld for Privacy ehf",
                     email=f"{EMAIL_HASH}s@withheldforprivacy.com")
        snap = wh.from_vt(rec["attributes"], privacy_service_name)
        assert snap["privacy"]["service"].startswith("Withheld for Privacy")
        assert "email domain" in snap["privacy"]["basis"]
        reg = snap["contacts"]["registrant"]
        assert reg["email"]["privacy_value"] and reg["organization"]["privacy_value"]
        assert reg["state"]["privacy_value"]  # every hashed value of a protected record
        assert wh.contact_pivots([snap]) == []

    def test_privacy_by_privacyguardian_domain(self):
        assert privacy_service_name("pw-0123456789abcdef@privacyguardian.org").startswith("PrivacyGuardian")
        assert privacy_service_name("contactprivacy.com").startswith("Contact Privacy")
        assert privacy_service_name("new-home.example.com") is None


class TestSummarize:
    def _snaps(self, records):  # noqa: ANN001
        return [wh.from_vt(r["attributes"], privacy_service_name) for r in records]

    def test_transfer_reregistration_and_periods(self):
        snaps = self._snaps([
            record("2024-03-05"), record("2024-03-06", full=False), record("2024-09-01"),
            record("2025-02-01", registrar=REG_B), record("2025-02-02", registrar=REG_B, full=False),
            record("2025-08-01", registrar=REG_B, created="2025-07-30T00:00:00Z"),
        ])
        out = wh.summarize(snaps)
        types = [c["type"] for c in out["changes"]]
        assert "registrar_transfer" in types and "re_registered" in types
        transfer = next(c for c in out["changes"] if c["type"] == "registrar_transfer")
        assert transfer["from"] == "Example Registrar, LLC (IANA 9999)" and transfer["to"] == "Other Registrar Inc. (IANA 9998)"
        assert transfer["seen"] == "2025-02-01" and transfer["previous_seen"] == "2024-09-01"
        assert [(p["from"], p["to"], p["snapshots"]) for p in out["periods"]] == [
            ("2024-03-05", "2024-09-01", 3), ("2025-02-01", "2025-02-02", 2), ("2025-08-01", "2025-08-01", 1)]
        s = out["summary"]
        assert s["re_registered"] is True and s["registrar_transfers"] == 1 and s["created"] == "2025-07-30"
        assert s["registrar_at_creation"]["registrar"] == "Other Registrar Inc. (IANA 9998)"
        assert s["registrar_at_creation"]["days_after_creation"] == 2 and "note" not in s["registrar_at_creation"]
        assert s["earliest_registrar"] == "Example Registrar, LLC (IANA 9999)"

    def test_late_first_snapshot_note_and_earlier_creation(self):
        out = wh.summarize(self._snaps([record("2025-01-01"),
                                        record("2025-02-01", created="2020-01-01T00:00:00Z")]))
        change = next(c for c in out["changes"] if c["type"] == "creation_date_changed")
        assert change["from"] == "2024-03-01" and change["to"] == "2020-01-01"
        out = wh.summarize(self._snaps([record("2025-01-01")]))
        assert "days after creation" in out["summary"]["registrar_at_creation"]["note"]

    def test_name_server_change_and_blip_smoothing(self):
        other = ("ana.ns.cloudflare.com", "bob.ns.cloudflare.com")
        snaps = self._snaps([record("2025-01-01"), record("2025-01-02", ns=("ns1.relay.example.com",)),
                             record("2025-01-03"), record("2025-03-01", ns=other)])
        out = wh.summarize(snaps)
        ns = [c for c in out["changes"] if c["type"] == "name_servers"]
        assert len(ns) == 1 and ns[0]["added"] == list(other) and ns[0]["seen"] == "2025-03-01"
        assert out["summary"]["smoothed_blips"]["name_servers"] == 1
        assert out["summary"]["current_name_servers"] == list(other)

    def test_contact_and_privacy_changes(self):
        protected = dict(org="Privacy service provided by Withheld for Privacy ehf",
                         email=f"{EMAIL_HASH}s@withheldforprivacy.com")
        snaps = self._snaps([
            record("2025-01-01"), record("2025-02-01", org="1111222233334444"),
            record("2025-03-01", email="5555666677778888s@"),  # e-mail redacted: no privacy verdict
            record("2025-04-01", **protected)])
        out = wh.summarize(snaps)
        contact = [c for c in out["changes"] if c["type"] == "registrant_contact"]
        assert contact[0]["field"] == "registrant.organization" and contact[0]["from"] == ORG_HASH
        assert contact[0]["vt_hashed"] is True
        privacy = [c for c in out["changes"] if c["type"] == "privacy"]
        assert len(privacy) == 1 and privacy[0]["to"].startswith("Withheld") and privacy[0]["from"] is None
        pivots = {(p["field"], p["value"]) for p in wh.contact_pivots(snaps)}
        assert ("registrant.organization", ORG_HASH) in pivots and ("registrant.email", EMAIL_HASH) in pivots
        assert not any("withheld" in v.lower() for _f, v in pivots)
        assert out["summary"]["privacy_services"] == ["Withheld for Privacy (Namecheap)"]


# ---------------------------------------------------------------------------- service

class TestService:
    def test_history_entities_and_cache(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [record("2024-03-05"), record("2024-09-01", ns=("ana.ns.cloudflare.com", "bob.ns.cloudflare.com")),
                      record("2025-02-01", registrar=REG_B, ns=("ana.ns.cloudflare.com", "bob.ns.cloudflare.com"))])
        out = svc_keyed.whois_history(DOMAIN)
        assert out["tool"] == "whois_history" and out["target"] == DOMAIN and not out.get("error")
        data = out["results"]["virustotal"]["data"]
        assert data["summary"]["registrar_transfers"] == 1 and data["returned"] == 3 and data["total"] == 3
        assert data["snapshots"][0]["seen"].startswith("2025-02-01")  # newest first
        assert data["snapshots"][0]["registrant"]["organization"]["vt_hashed"] is True
        assert "contacts" not in data["snapshots"][0]  # registrant only by default
        ents = {(e["type"], e["value"]): e for e in out["entities"]}
        registrar = ents[("registrar", "Example Registrar, LLC (IANA 9999)")]
        assert registrar["relation"] == "registered at (2024-03-05..2024-03-05)"
        assert registrar["first_seen"] == "2024-03-05" and registrar["last_seen"] == "2024-09-01"
        assert registrar["tier"] == "context"
        ns = ents[("domain", "ns1.relay.example.com")]
        assert ns["relation"].startswith("delegated to (2024-03-05..2024-03-05")
        assert ents[("domain", "ana.ns.cloudflare.com")]["noise"] == "shared_nameserver"
        assert ents[("domain", "new-home.example.com")]["relation"].startswith("registrant email domain")
        assert len(netjail.calls) == 1
        again = svc_keyed.whois_history(DOMAIN)
        assert len(netjail.calls) == 1 and again["results"]["virustotal"]["cached_at"]
        assert out["quota"]["virustotal"]["used"]["day"] == 1
        json.dumps(out)

    def test_privacy_email_domain_is_not_an_entity(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [record("2025-01-01", email=f"{EMAIL_HASH}s@privacyguardian.org",
                             org="PrivacyGuardian.org llc")])
        out = svc_keyed.whois_history(DOMAIN)
        assert not any(e["value"] == "privacyguardian.org" for e in out["entities"])
        assert any("privacy service in use" in w for w in out["warnings"])

    def test_subdomain_asks_registered_domain(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, {"example.com": [record("2025-01-01")]})
        out = svc_keyed.whois_history("https://mail.relay.example.com/login")
        assert out["target"] == "example.com"
        assert any("per registered domain" in w for w in out["warnings"])
        assert "/domains/example.com/historical_whois" in netjail.calls[0].url

    def test_paging_cursor_and_max_pages(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [record(f"2025-01-{d:02d}") for d in range(1, 8)])
        first = svc_keyed.whois_history(DOMAIN, limit=3)
        assert first["next_cursor"] == "3" and first["results"]["virustotal"]["data"]["returned"] == 3
        assert any("older ones are on the next page" in w for w in first["warnings"])
        second = svc_keyed.whois_history(DOMAIN, limit=3, cursor=first["next_cursor"])
        assert second["results"]["virustotal"]["data"]["snapshots"][0]["seen"].startswith("2025-01-04")
        allp = svc_keyed.whois_history(DOMAIN, limit=3, max_pages=5, fresh=True)
        data = allp["results"]["virustotal"]["data"]
        assert data["returned"] == 7 and data["pages_fetched"] == 3 and allp.get("next_cursor") is None
        assert data["summary"]["first_seen"] == "2025-01-01"

    def test_no_history_and_bad_input(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [], status=404)
        out = svc_keyed.whois_history(DOMAIN)
        assert not out.get("error") and any("no WHOIS history" in w for w in out["warnings"])
        assert svc_keyed.whois_history("198.51.100.7")["error"].startswith("whois_history needs a domain")

    def test_budget_exhausted(self, svc_keyed, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=0,minute=100")
        _Vt(netjail, [record("2025-01-01")])
        out = svc_keyed.whois_history(DOMAIN)
        assert out["error"].startswith("budget_exhausted") and not netjail.calls

    def test_vt_relations_points_to_whois_history(self, svc_keyed, netjail):  # noqa: ANN001
        out = svc_keyed.vt_relations(DOMAIN, relationships=["historical_whois"])
        assert out["error"].startswith("unknown_relationship") and "whois_history" in out["hint"]
        assert not netjail.calls


class TestBulk:
    def _wait(self, svc, job_id):  # noqa: ANN001
        deadline = time.time() + 10
        while time.time() < deadline:
            out = svc.bulk_status(job_id)
            if out["job"]["status"] == "done":
                return out
            time.sleep(0.05)
        raise AssertionError("bulk job did not finish")

    def test_rows_and_shared_values(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        other = "other-target.example"
        protected = dict(org="Privacy service provided by Withheld for Privacy ehf",
                         email=f"{EMAIL_HASH}s@withheldforprivacy.com")
        _Vt(netjail, {DOMAIN: [record("2024-03-05"), record("2025-02-01", registrar=REG_B)],
                      other: [record("2024-05-01")],
                      "privacy-target.example": [record("2024-06-01", **protected)]})
        started = svc_keyed.whois_history_bulk([DOMAIN, other, "privacy-target.example", DOMAIN, "198.51.100.7"],
                                               wait_seconds=5)
        assert started["tool"] == "whois_history_bulk"
        assert started["plan"]["virustotal"]["calls_needed"] == 3
        out = self._wait(svc_keyed, started["job"]["id"])
        rows = {r["target"]: r for r in out["rows"]}
        assert rows[DOMAIN]["registrar_at_creation"] == "Example Registrar, LLC (IANA 9999)"
        assert rows[DOMAIN]["current_registrar"] == "Other Registrar Inc. (IANA 9998)"
        assert rows[DOMAIN]["registrar_transfers"] == 1
        assert rows["privacy-target.example"]["privacy_services"]
        shared = {(s["field"], s["value"]): s for s in out["shared_contact_values"]}
        org = shared[("registrant.organization", ORG_HASH)]
        assert org["domain_count"] == 2 and set(org["domains"]) == {DOMAIN, other}
        assert not any("withheld" in v.lower() for _f, v in shared)  # privacy values never shared pivots
        assert any("registrant values appear on more than one domain" in w for w in out["warnings"])
        assert any("not a domain" in w for w in started["warnings"])
        assert len(netjail.calls) == 3

    def test_refuse_and_trim(self, svc_keyed, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1,minute=100")
        _Vt(netjail, {DOMAIN: [record("2024-03-05")], "other-target.example": [record("2024-05-01")]})
        refused = svc_keyed.whois_history_bulk([DOMAIN, "other-target.example"])
        assert refused["error"] == "budget_insufficient" and not netjail.calls
        assert refused["plan"]["virustotal"]["calls_needed"] == 2
        started = svc_keyed.whois_history_bulk([DOMAIN, "other-target.example"], on_budget="trim", wait_seconds=5)
        out = self._wait(svc_keyed, started["job"]["id"])
        rows = {r["target"]: r for r in out["rows"]}
        assert rows["other-target.example"]["trimmed"] == ["virustotal"] and rows[DOMAIN]["snapshots"] == 1
        assert len(netjail.calls) == 1


# ---------------------------------------------------------------------------- console + render

class TestConsoleAndRender:
    def test_parse(self):
        from stealthops.console_parse import next_page, parse_pivot_command
        assert parse_pivot_command(["whois", "history", "evil-target[.]example", "pages=2", "n=20", "all"]) == (
            "whois_history", {"domain": DOMAIN, "max_pages": 2, "limit": 20, "all_contacts": True})
        assert parse_pivot_command(["wh", "hist"], last_target=DOMAIN) == ("whois_history", {"domain": DOMAIN})
        assert parse_pivot_command(["whois", "history"]).startswith("usage: whois history")
        assert parse_pivot_command(["whois", DOMAIN]) is None
        nxt = next_page({"method": "whois_history", "kwargs": {"domain": DOMAIN}, "result": {"next_cursor": "40"}})
        assert nxt == ("whois_history", {"domain": DOMAIN, "cursor": "40"})

    def test_render(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        from stealthops.formatter import format_envelope
        _Vt(netjail, [record("2024-03-05"), record("2025-02-01", registrar=REG_B),
                      record("2025-08-01", registrar=REG_B, created="2025-07-30T00:00:00Z")])
        text = format_envelope(svc_keyed.whois_history(DOMAIN), full=True)
        assert "registrar at creation: Other Registrar Inc. (IANA 9998)" in text
        assert "RE-REGISTERED" in text and "registrar_transfer" in text
        assert "snapshots (newest first):" in text and ORG_HASH in text


# ---------------------------------------------------------------------------- v1.1.60 fixes

PRIV_HASH = "abab0000cdcd1111"  # a synthetic privacy-service organization hash
PROTECTED = dict(org=PRIV_HASH, email=f"{EMAIL_HASH}s@withheldforprivacy.com")
HIDDEN = dict(org=PRIV_HASH, email="9876fedc9876fedcs@")  # same service, e-mail hidden in this record


class TestCanonicalRegistrar:
    def test_iana_name_replaces_spelling(self):
        a = wh.from_vt(record("2025-01-01", registrar=("Namesilo,LLC", "1479"))["attributes"])
        b = wh.from_vt(record("2025-01-01", registrar=("NameSilo, LLC", "1479"))["attributes"])
        assert a["registrar"] == b["registrar"] == "NameSilo, LLC"
        assert a["registrar_as_published"] == "Namesilo,LLC" and b["registrar_as_published"] is None
        assert wh.registrar_label(a) == "NameSilo, LLC (IANA 1479)"

    def test_unknown_or_reserved_id_keeps_published_name(self):
        snap = wh.from_vt(record("2025-01-01")["attributes"])  # 9999 is IANA "Reserved ..."
        assert snap["registrar"] == "Example Registrar, LLC" and wh.registrar_name("9999") is None


class TestKnownPrivacyHashes:
    def test_learned_hash_marks_records_without_email(self):
        snaps = [wh.from_vt(record("2025-01-01", **PROTECTED)["attributes"], privacy_service_name),
                 wh.from_vt(record("2025-01-01", **HIDDEN)["attributes"], privacy_service_name)]
        assert snaps[1]["privacy"] is None  # per record, the second one can't tell
        learned = wh.learn_privacy(snaps)
        assert learned[PRIV_HASH].startswith("Withheld for Privacy")
        assert wh.apply_known_privacy(snaps, learned) > 0
        assert snaps[1]["privacy"]["learned"] is True
        assert snaps[1]["contacts"]["registrant"]["organization"]["privacy_service"].startswith("Withheld")
        assert wh.contact_pivots(snaps) == []
        assert wh.learn_privacy([snaps[1]]) == {}  # learned-only records never teach (no chains)

    def test_seeded_hash_without_any_visible_service(self):
        snap = wh.from_vt(record("2025-01-01", org="4b7a0912c26a13e2", email="9876fedc9876fedcs@")["attributes"])
        wh.apply_known_privacy([snap], wh.SEED_PRIVACY_HASHES)
        assert snap["privacy"]["service"].startswith("Withheld for Privacy")

    def test_table_persists_across_domains(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        from stealthops.service.whois_history_tools import _privacy_path, known_privacy_hashes
        _Vt(netjail, {DOMAIN: [record("2025-01-01", **PROTECTED)],
                      "other-target.example": [record("2025-02-01", **HIDDEN)]})
        svc_keyed.whois_history(DOMAIN)
        assert PRIV_HASH in known_privacy_hashes() and _privacy_path().exists()
        out = svc_keyed.whois_history("other-target.example")
        data = out["results"]["virustotal"]["data"]
        assert data["contact_pivots"] == [] and data["privacy_values_marked_from_known_hashes"] > 0
        assert data["summary"]["privacy_services"] == ["Withheld for Privacy (Namecheap)"]

    def test_bulk_moves_privacy_hash_out_of_leads(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        # The domains that hide the e-mail run first; the hash is learned from the last one.
        order = ["a-target.example", "b-target.example", "c-target.example"]
        _Vt(netjail, {order[0]: [record("2025-01-01", **HIDDEN)], order[1]: [record("2025-01-02", **HIDDEN)],
                      order[2]: [record("2025-01-03", **PROTECTED)]})
        started = svc_keyed.whois_history_bulk(order, wait_seconds=5)
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        assert not any(s["value"] == PRIV_HASH for s in out["shared_contact_values"])
        priv = next(s for s in out["privacy_shared_values"] if s["value"] == PRIV_HASH)
        assert priv["domain_count"] >= 2 and priv["privacy_service"].startswith("Withheld")
        row = next(r for r in out["rows"] if r["target"] == order[0])
        assert all(p.get("privacy_value") for p in row.get("contact_pivots") or [] if p["value"] == PRIV_HASH)


class TestPossiblePrivacy:
    def test_service_like_email_domain(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [record("2025-01-01", email=f"{EMAIL_HASH}s@whois-relay-mail.example")])
        out = svc_keyed.whois_history(DOMAIN)
        data = out["results"]["virustotal"]["data"]
        assert data["summary"]["possible_privacy_email_domains"] == ["whois-relay-mail.example"]
        assert all(p.get("possible_privacy") for p in data["contact_pivots"])
        assert any("looks like a privacy / proxy service (unconfirmed)" in w for w in out["warnings"])

    def test_own_domain_is_not_a_hint(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, {"whois-shop.example": [record("2025-01-01", email=f"{EMAIL_HASH}s@whois-shop.example")]})
        out = svc_keyed.whois_history("whois-shop.example")
        assert out["results"]["virustotal"]["data"]["summary"]["possible_privacy_email_domains"] == []

    def test_bulk_email_domain_on_many_domains(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        names = ["a-target.example", "b-target.example", "c-target.example"]
        _Vt(netjail, {n: [record("2025-01-01", org=f"{i}{i}{i}{i}0000{i}{i}{i}{i}1111",
                                 email=f"{EMAIL_HASH}s@shared-mailbox.example")] for i, n in enumerate(names)})
        started = svc_keyed.whois_history_bulk(names, wait_seconds=5)
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        shared = out["shared_email_domains"][0]
        assert shared["email_domain"] == "shared-mailbox.example" and shared["domain_count"] == 3
        assert shared["possible_privacy"] is True


class TestEmailOnlyRelay:
    def test_relay_masks_only_the_email(self):
        snap = wh.from_vt(record("2025-01-01", email=f"{EMAIL_HASH}s@contact.gandi.net")["attributes"],
                          privacy_service_name)
        assert snap["privacy"]["service"] == "Gandi contact relay" and snap["privacy"]["scope"] == "email"
        reg = snap["contacts"]["registrant"]
        assert reg["email"]["privacy_value"] is True
        assert "privacy_value" not in reg["organization"]  # the owner's organization, still a lead
        assert wh.learn_privacy([snap]) == {EMAIL_HASH: "Gandi contact relay"}
        assert ("registrant.organization", ORG_HASH) in {(p["field"], p["value"]) for p in wh.contact_pivots([snap])}


# ---------------------------------------------------------------------------- v1.1.61 fixes

class TestRawCacheAcrossReleases:
    def test_pages_survive_a_version_change(self, svc_keyed, netjail, vt_fast, monkeypatch):  # noqa: ANN001
        from stealthops import _version
        _Vt(netjail, [record("2025-01-01")])
        first = svc_keyed.whois_history(DOMAIN)
        assert len(netjail.calls) == 1 and not first["results"]["virustotal"]["cached_at"]
        monkeypatch.setattr(_version, "__version__", "99.0.0")
        again = svc_keyed.whois_history(DOMAIN)
        assert len(netjail.calls) == 1 and again["results"]["virustotal"]["cached_at"]
        assert again["results"]["virustotal"]["data"]["summary"] == first["results"]["virustotal"]["data"]["summary"]

    def test_cached_page_is_parsed_after_reading(self, svc_keyed, netjail, vt_fast, monkeypatch):  # noqa: ANN001
        _Vt(netjail, [record("2025-01-01", org="7777aaaa7777aaaa", email="9876fedc9876fedcs@")])
        assert svc_keyed.whois_history(DOMAIN)["results"]["virustotal"]["data"]["contact_pivots"]
        # A later release learns the hash: the cached page shows it without a new call.
        monkeypatch.setitem(wh.SEED_PRIVACY_HASHES, "7777aaaa7777aaaa", "Example privacy service")
        out = svc_keyed.whois_history(DOMAIN)
        assert len(netjail.calls) == 1 and out["results"]["virustotal"]["data"]["contact_pivots"] == []


class TestPrivacyGuardianSeedAndWeakFields:
    def test_seeded_organization(self):
        snap = wh.from_vt(record("2025-01-01", org="566bb814321610e4", email="9876fedc9876fedcs@")["attributes"])
        wh.apply_known_privacy([snap], wh.SEED_PRIVACY_HASHES)
        assert snap["privacy"]["service"].startswith("PrivacyGuardian")
        assert wh.contact_pivots([snap]) == []

    def test_weak_fields_are_never_learned(self):
        snap = wh.from_vt(record("2025-01-01", **PROTECTED)["attributes"], privacy_service_name)
        learned = wh.learn_privacy([snap])
        assert PRIV_HASH in learned and "eeee5555ffff6666" not in learned  # state hash stays out


class TestPrivacySharedValues:
    def test_filled_from_visible_privacy(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        names = ["a-target.example", "b-target.example"]
        _Vt(netjail, {n: [record("2025-01-01", **PROTECTED)] for n in names})
        started = svc_keyed.whois_history_bulk(names, wait_seconds=5)
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        priv = next(s for s in out["privacy_shared_values"] if s["value"] == PRIV_HASH)
        assert priv["domain_count"] == 2 and priv["privacy_service"].startswith("Withheld")
        assert not any(s["value"] == PRIV_HASH for s in out["shared_contact_values"])
        assert any("known privacy-service hashes" in w for w in out["warnings"])


class TestFreemail:
    def test_freemail_is_neither_privacy_nor_a_link(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        names = ["a-target.example", "b-target.example", "c-target.example"]
        _Vt(netjail, {n: [record("2025-01-01", org=f"{i}{i}{i}{i}0000{i}{i}{i}{i}2222",
                                 email=f"{i}{i}{i}{i}3333{i}{i}{i}{i}4444s@gmail.com")] for i, n in enumerate(names)})
        started = svc_keyed.whois_history_bulk(names, wait_seconds=5)
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        row = out["shared_email_domains"][0]
        assert row["email_domain"] == "gmail.com" and row["freemail"] is True and "possible_privacy" not in row
        assert not any("privacy / forwarding service" in w for w in out["warnings"])
        single = svc_keyed.whois_history(names[0])
        gmail = next(e for e in single["entities"] if e["value"] == "gmail.com")
        assert gmail["noise"] == "freemail"
        assert single["results"]["virustotal"]["data"]["summary"]["possible_privacy_email_domains"] == []


# ---------------------------------------------------------------------------- v1.1.62 (E, F)

class TestMorePrivacyServicesAndRegistrarProxy:
    def test_whoisguard_is_known(self):
        snap = wh.from_vt(record("2025-01-01", email=f"{EMAIL_HASH}s@whoisguard.com")["attributes"],
                          privacy_service_name)
        assert snap["privacy"]["service"].startswith("WhoisGuard") and snap["possible_privacy"] is None
        assert ORG_HASH in wh.learn_privacy([snap])

    def test_registrar_own_domain_is_possible_privacy(self):
        snap = wh.from_vt(record("2025-01-01", email=f"{EMAIL_HASH}s@exampleregistrar.example")["attributes"],
                          privacy_service_name)
        assert snap["possible_privacy"]["registrar_proxy_address"] is True
        assert all(p.get("possible_privacy") for p in wh.contact_pivots([snap]))

    def test_subdomain_or_other_domain_is_not(self):
        for dom in ("new-home.example.com", "unrelated.example", "mail.exampleregistrar.example"):
            snap = wh.from_vt(record("2025-01-01", email=f"{EMAIL_HASH}s@{dom}")["attributes"], privacy_service_name)
            assert snap["possible_privacy"] is None, dom
        assert wh.is_registrar_domain("brandname.co.uk", ["Brandname Ltd"])
        assert not wh.is_registrar_domain("domains.example", ["Tucows Domains Inc."])  # not the name's start


# ---------------------------------------------------------------------------- registrar while on NS

NS_A = ("ns1.relay.example.com", "ns2.relay.example.com")
NS_B = ("ns1.dns-host.example", "ns2.dns-host.example")


class TestRegistrarsWhileOnNs:
    def _snaps(self):
        recs = [record("2024-01-01", ns=NS_A), record("2024-02-01", ns=NS_B), record("2024-03-01", ns=NS_B),
                record("2024-04-01", ns=NS_B, registrar=REG_B), record("2024-05-01", ns=NS_A),
                record("2024-05-15", ns=NS_A),  # two records: a one-record change would be smoothed
                record("2024-06-01", ns=NS_B, registrar=REG_B)]
        return [wh.from_vt(r["attributes"], privacy_service_name) for r in recs]

    def test_filter_normalised(self):
        assert wh.norm_ns_filter("*.DNS-host.example., dns-host.example ns9.x.example") == \
            ["dns-host.example", "ns9.x.example"]
        assert wh.ns_matches("ns1.dns-host.example", ["dns-host.example"])
        assert not wh.ns_matches("ns1.notdns-host.example", ["dns-host.example"])

    def test_windows_per_registrar_run(self):
        periods = wh.summarize(self._snaps())["periods"]
        windows = wh.registrars_on_ns(periods, ["dns-host.example"])
        assert [(w["registrar"], w["from"], w["to"]) for w in windows] == [
            ("Example Registrar, LLC (IANA 9999)", "2024-02-01", "2024-03-01"),
            ("Other Registrar Inc. (IANA 9998)", "2024-04-01", "2024-04-01"),
            ("Other Registrar Inc. (IANA 9998)", "2024-06-01", "2024-06-01")]
        assert windows[0]["after"] == "2024-01-01" and windows[0]["before"] == "2024-04-01"  # registrar changed, NS stayed
        assert windows[1]["before"] == "2024-05-01"
        assert windows[2].get("still_current") is True and not windows[0].get("still_current")

    def test_single_tool(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        _Vt(netjail, [record("2024-03-01", ns=NS_B), record("2024-01-01", ns=NS_A)])
        out = svc_keyed.whois_history(DOMAIN, ns_filter=["dns-host.example"])
        data = out["results"]["virustotal"]["data"]
        assert data["ns_filter"] == ["dns-host.example"]
        assert data["registrars_while_on_ns"][0]["from"] == "2024-03-01"
        none = svc_keyed.whois_history(DOMAIN, ns_filter="nowhere.example")
        assert none["results"]["virustotal"]["data"]["registrars_while_on_ns"] == []
        assert any("ns_filter" in w for w in none["warnings"])
        assert len(netjail.calls) == 1  # the filter costs no call

    def test_bulk_grouping(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        names = ["a-target.example", "b-target.example", "c-target.example"]
        _Vt(netjail, {names[0]: [record("2024-03-01", ns=NS_B)],
                      names[1]: [record("2024-03-01", ns=NS_B, registrar=REG_B)],
                      names[2]: [record("2024-03-01", ns=NS_A)]})
        started = svc_keyed.whois_history_bulk(names, wait_seconds=5, ns_filter="dns-host.example")
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        assert {(g["iana_id"], g["domain_count"]) for g in out["registrars_while_on_ns"]} == {("9999", 1), ("9998", 1)}
        assert out["ns_filter_unmatched"]["domains"] == [names[2]]

    def test_bulk_no_history_and_failed(self, svc_keyed, netjail, vt_fast):  # noqa: ANN001
        names = ["a-target.example", "d-target.example"]
        _Vt(netjail, {names[0]: [record("2024-03-01", ns=NS_B)], names[1]: []})
        started = svc_keyed.whois_history_bulk(names, wait_seconds=5, ns_filter="dns-host.example")
        out = TestBulk()._wait(svc_keyed, started["job"]["id"])
        assert out["ns_filter_no_history"]["domains"] == [names[1]] and out["ns_filter_unmatched"]["domain_count"] == 0
        assert "ns_filter_failed" not in out
        from stealthops.service.whois_history_tools import bulk_extras
        rows = [{"target": "e-target.example", "snapshots": 0, "registrars_while_on_ns": [],
                 "errors": {"virustotal": "http 500"}}]
        extra = bulk_extras(rows, rows)
        assert extra["ns_filter_failed"]["domains"] == ["e-target.example"]
        assert extra["ns_filter_no_history"]["domain_count"] == 0

    def test_console_and_render(self):
        from stealthops.console_parse import parse_pivot_command
        from stealthops.formatter import _whois_history_lines
        assert parse_pivot_command(["whois", "history", DOMAIN, "ns=dns-host.example"])[1]["ns_filter"] == \
            "dns-host.example"
        lines = _whois_history_lines({"domain": DOMAIN, "ns_filter": ["dns-host.example"],
                                      "registrars_while_on_ns": [{"registrar": "R (IANA 1)", "from": "2024-02-01",
                                                                  "to": "2024-03-01", "after": "2024-01-01"}]}, False)
        assert any("registrar while on dns-host.example" in x for x in lines)
        assert any("window between 2024-01-01 and now" in x for x in lines)
