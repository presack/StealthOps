"""Certificate transparency (crt.sh) search and its noise tags."""

from __future__ import annotations

from conftest import make_response
from helpers import TARGET_DOMAIN
from stealthops import noise


CRT_ROWS = [
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": TARGET_DOMAIN,
     "name_value": f"{TARGET_DOMAIN}\nwww.{TARGET_DOMAIN}\n*.{TARGET_DOMAIN}\nsister-brand.example",
     "not_before": "2026-09-01T00:00:00", "not_after": "2026-11-30T00:00:00"},
    {"id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": f"mail.{TARGET_DOMAIN}",
     "name_value": f"mail.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00", "not_after": "2026-12-30T00:00:00"},
    {"id": 3, "issuer_name": "C=US, O=Big CDN, CN=CA", "common_name": "cdn.example",
     "name_value": "\n".join([f"www.{TARGET_DOMAIN}"] + [f"customer{i}.example" for i in range(15)]),
     "not_before": "2026-08-01T00:00:00", "not_after": "2026-12-01T00:00:00"},
]


class TestCT:
    def test_names_cocerts_and_noise(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, CRT_ROWS)
        out = svc_keyed.ct_search(f"hxxps://{TARGET_DOMAIN.replace('.', '[.]')}/login")
        assert out["target"] == TARGET_DOMAIN and "q=%25." in netjail.calls[0].url
        d = out["results"]["crtsh"]["data"]
        assert d["certificate_count"] == 3 and d["wildcards"] == [f"*.{TARGET_DOMAIN}"]
        www = next(n for n in d["names"] if n["name"] == f"www.{TARGET_DOMAIN}")
        assert www["certificates"] == 2 and www["first_seen"] == "2026-08-01T00:00:00"
        ents = {e["value"]: e for e in out["entities"]}
        assert ents["sister-brand.example"]["relation"] == f"shares a certificate with {TARGET_DOMAIN}"
        assert "noise" not in ents["sister-brand.example"]
        assert ents["customer3.example"]["noise"] == "shared_certificate"
        svc_keyed.ct_search(TARGET_DOMAIN)
        assert len(netjail.calls) == 1  # cached

    def test_overloaded(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import crtsh
        monkeypatch.setattr(crtsh.time, "sleep", lambda s: None)
        netjail.responder = lambda m, url, kw: make_response(url, 502, "bad gateway", content_type="text/html")
        out = svc_keyed.ct_search(TARGET_DOMAIN)
        assert out["error"] == "crt.sh: http 502" and len(netjail.calls) == 2
        assert svc_keyed.ct_search("198.51.100.1")["error"] == "ct_search needs a domain"


class TestCTNoise:
    def test_random_and_mass_issued_names(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        rows = [{"id": 1, "issuer_name": 'C=US, O="Example CA, Inc.", CN=E1', "common_name": TARGET_DOMAIN,
                 "name_value": f"{TARGET_DOMAIN}\nwww.{TARGET_DOMAIN}", "not_before": "2026-09-01T00:00:00",
                 "not_after": "2026-12-01T00:00:00"},
                {"id": 2, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"www.{TARGET_DOMAIN}",
                 "name_value": f"www.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                 "not_after": "2026-12-30T00:00:00"}]
        rows += [{"id": 10 + i, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"q{i}x.{TARGET_DOMAIN}",
                  "name_value": f"q{i}x.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                  "not_after": "2026-12-30T00:00:00"} for i in range(60)]
        rows.append({"id": 99, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"xk7qz9wv3p.{TARGET_DOMAIN}",
                     "name_value": f"xk7qz9wv3p.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                     "not_after": "2026-12-30T00:00:00"})
        netjail.responder = lambda m, url, kw: make_response(url, 200, rows)
        out = svc_keyed.ct_search(TARGET_DOMAIN, limit=500)
        ents = {e["value"]: e for e in out["entities"]}
        assert ents[f"xk7qz9wv3p.{TARGET_DOMAIN}"]["noise"] == "ct_mass_issuance"
        assert ents[f"q5x.{TARGET_DOMAIN}"]["noise"] == "ct_mass_issuance"
        assert "noise" not in ents[f"www.{TARGET_DOMAIN}"]  # on two certificates: a real host
        issuers = out["results"]["crtsh"]["data"]["issuers"]
        assert "Example CA, Inc." in issuers and not any(k.startswith('"') or k.endswith('"') for k in issuers)


def test_ct_email_sans(netjail, svc) -> None:  # noqa: ANN001
    rows = [{"id": 1, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": TARGET_DOMAIN,
             "name_value": f"{TARGET_DOMAIN}\nadmin@{TARGET_DOMAIN}", "not_before": "2026-09-01T00:00:00",
             "not_after": "2026-12-01T00:00:00"}]
    netjail.responder = lambda m, url, kw: make_response(url, 200, rows)
    ents = {e["value"]: e["type"] for e in svc.ct_search(TARGET_DOMAIN)["entities"]}
    assert ents.get(f"admin@{TARGET_DOMAIN}") == "email"
    assert ents.get(TARGET_DOMAIN) == "domain"
