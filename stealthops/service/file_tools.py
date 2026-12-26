"""file_lookup: one report for a file hash from every malware source with a key (mixed into
StealthService).

VirusTotal (file report), MalwareBazaar (+ YARAify), Hybrid Analysis and Triage run side by side;
a source without a key is listed under `skipped`.  `file_summary` lines the sources up (detections,
family names, first seen, names, signer, sandbox scores); each source keeps its own block in
`results`, and entities from all sources are merged.  The single-source tools (vt_file,
bazaar_file, ha_file, triage_file) remain for a deeper look at one source.
"""

from __future__ import annotations

import contextvars
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from stealthops import entities as ent

FILE_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")

# (label, provider whose key is needed)
FILE_SOURCES: tuple[tuple[str, str], ...] = (
    ("virustotal", "virustotal"),
    ("malwarebazaar", "abusech"),
    ("hybridanalysis", "hybridanalysis"),
    ("triage", "triage"),
)


def _data(env: dict[str, Any], key: str) -> dict[str, Any]:
    block = (env.get("results") or {}).get(key) or {}
    data = block.get("data") if isinstance(block, dict) else None
    return data if isinstance(data, dict) else {}


def _add(values: list[str], *items: Any) -> None:
    for item in items:
        for v in item if isinstance(item, (list, tuple)) else [item]:
            text = str(v or "").strip()
            if text and text.lower() not in {x.lower() for x in values}:
                values.append(text)


def summarize(envs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The sources side by side: what each says about the file."""
    families: list[str] = []
    names: list[str] = []
    signers: list[str] = []
    first_seen: list[tuple[str, str]] = []
    verdicts: dict[str, str] = {}
    found_in: list[str] = []
    not_found: list[str] = []

    vt = _data(envs.get("virustotal") or {}, "virustotal")
    if vt.get("found"):
        found_in.append("virustotal")
        stats = vt.get("last_analysis_stats") or {}
        total = sum(v for k, v in stats.items() if isinstance(v, int) and k not in ("type-unsupported", "failure"))
        bad = int(stats.get("malicious") or 0)
        verdicts["virustotal"] = (f"{vt['detections']}" if vt.get("detections") else f"{bad}/{total}") + " engines malicious" + (
            f", {stats['suspicious']} suspicious" if stats.get("suspicious") else "")
        _add(families, vt.get("threat_label"), vt.get("threat_names"))
        _add(names, vt.get("meaningful_name"), (vt.get("names") or [])[:5])
        sig = vt.get("signature") or {}
        if isinstance(sig, dict) and sig.get("signers"):
            _add(signers, str(sig["signers"]).split(";")[0] + (" (verified)" if "Signed" in str(sig.get("verified"))
                                                                  else ""))
        if vt.get("first_submission"):
            first_seen.append((str(vt["first_submission"]), "virustotal first submission"))
    elif envs.get("virustotal"):
        not_found.append("virustotal")

    mb = _data(envs.get("malwarebazaar") or {}, "malwarebazaar")
    if mb.get("found"):
        found_in.append("malwarebazaar")
        f = mb.get("file") or mb  # bazaar_file data is the flat sample record
        _add(families, f.get("signature"))
        _add(names, f.get("file_name"))
        _add(signers, [c.get("subject_cn") for c in f.get("code_sign") or [] if isinstance(c, dict)])
        if f.get("first_seen"):
            first_seen.append((str(f["first_seen"]), "malwarebazaar first seen"))
        verdicts["malwarebazaar"] = "listed" + (f" as {f['signature']}" if f.get("signature") else "")
    elif envs.get("malwarebazaar"):
        not_found.append("malwarebazaar")
    yara = _data(envs.get("malwarebazaar") or {}, "yaraify")
    if yara.get("found") and yara.get("rule_count"):
        verdicts["yaraify"] = f"{yara['rule_count']} YARA rules matched"

    ha = _data(envs.get("hybridanalysis") or {}, "hybridanalysis")
    if ha.get("found"):
        found_in.append("hybridanalysis")
        f, r = ha.get("file") or {}, ha.get("report") or {}
        _add(families, f.get("family"), r.get("family"))
        _add(names, f.get("name"))
        score = r.get("threat_score", f.get("threat_score"))
        verdicts["hybridanalysis"] = (f"{f.get('verdict') or r.get('verdict') or 'no verdict'}"
                                      + (f", threat score {score}/100" if score is not None else ""))
        if f.get("submitted"):
            first_seen.append((str(f["submitted"]), "hybridanalysis submitted"))
    elif envs.get("hybridanalysis"):
        not_found.append("hybridanalysis")

    tg = _data(envs.get("triage") or {}, "triage")
    if tg.get("found"):
        found_in.append("triage")
        r = tg.get("report") or {}
        _add(families, r.get("family"))
        if r.get("score") is not None:
            verdicts["triage"] = f"score {r['score']}/10" + (
                f", {len(r['malware_configs'])} malware config(s) extracted" if r.get("malware_configs") else "")
        if r.get("created"):
            first_seen.append((str(r["created"]), "triage submitted"))
    elif envs.get("triage"):
        not_found.append("triage")

    flagged = []
    if vt.get("found") and (int((vt.get("last_analysis_stats") or {}).get("malicious") or 0)
                            or int((vt.get("last_analysis_stats") or {}).get("suspicious") or 0)):
        flagged.append("virustotal")
    if mb.get("found"):
        flagged.append("malwarebazaar")
    ha_verdict = str(((ha.get("file") or {}).get("verdict") or (ha.get("report") or {}).get("verdict") or "")).lower()
    if ha_verdict in ("malicious", "suspicious"):
        flagged.append("hybridanalysis")
    tg_score = (tg.get("report") or {}).get("score")
    if isinstance(tg_score, (int, float)) and tg_score >= 6:
        flagged.append("triage")
    whitelisted = ha_verdict == "whitelisted" or bool((ha.get("file") or {}).get("whitelisted"))
    first_seen.sort()
    # Hybrid Analysis and AV labels sometimes give an exploit's CVE as the "family"
    cves = [f for f in families if re.fullmatch(r"(?i)cve-\d{4}-\d{4,}", str(f))]
    families = [f for f in families if f not in cves]
    out = {
        "found_in": found_in, "not_found_in": not_found, "verdicts": verdicts,
        "family_names": families[:10], "exploits": [c.upper() for c in cves][:5], "names": names[:8], "signers": signers[:5],
        "first_seen": {"date": first_seen[0][0], "source": first_seen[0][1]} if first_seen else None,
    }
    if found_in and not flagged:
        out["assessment"] = ("likely benign: no source flags this file"
                             + ("; Hybrid Analysis whitelists it" if whitelisted else "")
                             + " (a generic file many servers serve is not a link)")
    elif flagged:
        out["flagged_by"] = flagged
    if len(families) > 1:
        out["family_note"] = ("sources name families differently (AV labels, YARA, sandbox parsers): agreement "
                              "between independent sources is the stronger signal")
    return {k: v for k, v in out.items() if v not in (None, [], {})}


class FileToolsMixin:  # noqa: D101 (file_lookup)
    def file_lookup(self, file_hash: str, defang: bool = False, fresh: bool = False,
                    behaviour: bool | str = False) -> dict[str, Any]:
        """Every malware source with a key for one MD5/SHA-1/SHA-256, side by side: VirusTotal,
        MalwareBazaar (+ YARAify), Hybrid Analysis, Triage.  Passive; each source's calls, caching
        and budget are those of its own tool (vt_file, bazaar_file, ha_file, triage_file)."""
        def run() -> dict[str, Any]:
            from stealthops.service import _SUBCALL
            self._refresh_keys()
            value = str(file_hash or "").strip().lower()
            if not FILE_HASH_RE.match(value):
                return self._envelope("file_lookup", str(file_hash)[:80],
                                      error="file_hash must be an MD5, SHA-1 or SHA-256")
            tools: dict[str, Callable[[], dict[str, Any]]] = {
                "virustotal": lambda: self.vt_file(value, fresh=fresh, behaviour=behaviour),
                "malwarebazaar": lambda: self.bazaar_file(value, fresh=fresh),
                "hybridanalysis": lambda: self.ha_file(value, fresh=fresh),
                "triage": lambda: self.triage_file(value, fresh=fresh),
            }
            skipped = []
            todo = []
            for label, provider in FILE_SOURCES:
                if self.manager._keys.get(provider):
                    todo.append(label)
                else:
                    skipped.append({"source": label, "reason": "missing_api_key", "key_provider": provider})

            def call(label: str) -> dict[str, Any]:
                _SUBCALL.set(True)
                return tools[label]()

            envs: dict[str, dict[str, Any]] = {}
            if todo:
                with ThreadPoolExecutor(max_workers=len(todo)) as pool:
                    futures = {label: pool.submit(contextvars.copy_context().run, call, label) for label in todo}
                    envs = {label: f.result() for label, f in futures.items()}
            results: dict[str, Any] = {}
            entities: list[dict[str, Any]] = []
            warnings: list[str] = []
            for label in todo:
                env = envs[label]
                results.update(env.get("results") or {})
                entities.extend(env.get("entities") or [])
                err = env.get("error")
                if err and not str(err).startswith("not_found"):
                    warnings.append(f"{label}: {err}")
                warnings.extend(f"{label}: {w}" for w in env.get("warnings") or [])
            summary = summarize(envs)
            if summary.get("family_names"):
                context, ctx_warnings = self.family_context(summary["family_names"], fresh=fresh)
                if context:
                    summary["family_context"] = context
                    summary["family_context_note"] = ("Malpedia entries whose name or alias equals a family name "
                                                      "the sources gave: what the family is, not proof this file "
                                                      "belongs to it")
                warnings.extend(ctx_warnings)
            if os.environ.get("MALPEDIA_API_KEY", "").strip() and len(value) in (32, 64):
                mp = self.malpedia_sample(value, fresh=fresh)
                if mp.get("results"):
                    results.update(mp["results"])
                if mp.get("error") and not str(mp["error"]).startswith("not_found"):
                    warnings.append(f"malpedia: {mp['error']}")
                if ((mp.get("results") or {}).get("malpedia") or {}).get("data", {}).get("found"):
                    summary.setdefault("found_in", []).append("malpedia")
            queries = pivot_queries(results, value)
            if queries:
                summary["pivot_queries"] = queries
            if not todo:
                warnings.insert(0, "no file source has a key: set VIRUSTOTAL_API_KEY, ABUSECH_API_KEY, "
                                   "HYBRIDANALYSIS_API_KEY or TRIAGE_API_KEY")
            elif not summary.get("found_in"):
                warnings.insert(0, "no source has this file: absence means it wasn't submitted to them, "
                                   "not that it is clean")
            seen: dict[tuple[str, str, str], dict[str, Any]] = {}
            for e in entities:
                key = (str(e.get("type")), str(e.get("value")).lower(), str(e.get("source")))
                seen.setdefault(key, e)
            merged = sorted(seen.values(), key=lambda e: bool(e.get("noise")))
            return self._envelope("file_lookup", value, target_type="hash",
                                  results={"file_summary": {"ok": True, "class": "summary", "data": summary},
                                           **results},
                                  entities=merged, warnings=warnings, defang=defang, skipped=skipped)
        return self._safe("file_lookup", file_hash, run)


# similar_samples: query kind -> per-source kind.  MalwareBazaar and Hybrid Analysis answers checked
# live 2026-12-19; Triage from its documentation (family:/tag: search).
SIMILAR_KINDS: dict[str, dict[str, str]] = {
    "imphash": {"malwarebazaar": "imphash", "hybridanalysis": "imphash"},
    "tlsh": {"malwarebazaar": "tlsh"},
    "telfhash": {"malwarebazaar": "telfhash"},
    "gimphash": {"malwarebazaar": "gimphash"},
    "dhash_icon": {"malwarebazaar": "dhash_icon"},
    "ssdeep": {"hybridanalysis": "ssdeep"},
    "authentihash": {"hybridanalysis": "authentihash"},
    "similar_to": {"hybridanalysis": "similar_to"},
    "family": {"malwarebazaar": "family", "hybridanalysis": "family", "triage": "family"},
    "tag": {"malwarebazaar": "tag", "hybridanalysis": "tag", "triage": "tag"},
    "yara": {"malwarebazaar": "yara"},
    "signer": {"malwarebazaar": "signer"},
    "issuer": {"malwarebazaar": "issuer"},
    "serial": {"malwarebazaar": "serial"},
    "clamav": {"malwarebazaar": "clamav"},
    "filename": {"hybridanalysis": "filename"},
}
_SOURCE_KEY = {"malwarebazaar": "abusech", "hybridanalysis": "hybridanalysis", "triage": "triage"}


_PLACEHOLDER_RE = re.compile(r"(?i)(unknown|none|null|nil|n/?a|-+|\?+|0+|undefined|not available)")


def is_placeholder(text: Any) -> bool:
    """Values sources print when they have none ("Unknown", "None", all zeros): never a pivot."""
    value = str(text or "").strip()
    return not value or bool(_PLACEHOLDER_RE.fullmatch(value))


def pivot_queries(results: dict[str, Any], value: str) -> list[dict[str, str]]:
    """similar_samples calls worth making for this file, from what the sources reported."""
    mb = (results.get("malwarebazaar") or {}).get("data") or {}
    vt = (results.get("virustotal") or {}).get("data") or {}
    ha = ((results.get("hybridanalysis") or {}).get("data") or {})
    out: list[dict[str, str]] = []

    def add(kind: str, val: Any, why: str) -> None:
        text = str(val or "").strip()
        if is_placeholder(text):
            return
        if not any(q["kind"] == kind and q["value"] == text for q in out):
            out.append({"kind": kind, "value": text, "why": why,
                        "call": f"similar_samples(kind={kind!r}, value={text!r})"})
    add("imphash", mb.get("imphash") or (vt.get("pe_info") or {}).get("imphash") or
        (ha.get("report") or {}).get("imphash"), "same import table: often the same build or packer")
    add("dhash_icon", mb.get("dhash_icon"), "same icon")
    for signer in mb.get("code_sign") or []:
        add("signer", signer.get("subject_cn"), "same code-signing subject: a shared certificate is a strong link")
        add("serial", signer.get("serial_number"), "same signing certificate serial")
    if ha.get("found"):
        add("similar_to", value if len(value) == 64 else (ha.get("file") or {}).get("sha256"),
            "Hybrid Analysis' own similarity search")
    add("family", mb.get("signature"), "other samples of the family (broad)")
    return out[:8]


def _sample_rows(source: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for r in payload.get("samples") or []:
        sha = str(r.get("sha256") or "").lower()
        if len(sha) != 64:
            continue
        verdict = str(r.get("verdict") or "").lower()
        detected = whitelisted = None
        if source == "hybridanalysis" and verdict:
            detected = verdict in ("malicious", "suspicious")
            whitelisted = verdict == "whitelisted"
        elif source == "triage" and isinstance(r.get("score"), (int, float)):
            detected = True if r["score"] >= 6 else (False if r["score"] <= 3 else None)
        elif source == "malwarebazaar":
            detected = True   # MalwareBazaar only takes malware
        rows.append({"sha256": sha, "first_seen": r.get("first_seen") or r.get("analysed") or r.get("submitted"),
                     "family": r.get("family"), "name": r.get("name"),
                     "verdict": r.get("verdict") or (f"score {r['score']}/10" if r.get("score") is not None else None),
                     "source": source, "link": r.get("link"), "detected": detected, "whitelisted": whitelisted})
    return rows


# Sources that list only reported malware: a hash from them counts as detected.
_MALWARE_ONLY_SOURCES = {"threatfox", "urlhaus", "malwarebazaar", "abusech"}
BENIGN_AGE_DAYS = 365


def tag_benign(samples: list[dict[str, Any]]) -> None:
    """Mark merged samples no source flags: noise=benign_common_file when Hybrid Analysis whitelists the
    file, or when it was first seen a year or more before the result's earliest detected sample (a
    generic file many servers serve); else noise=no_detections.  Unassessed samples stay untagged."""
    from datetime import datetime
    def when(text: Any) -> datetime | None:
        try:
            return datetime.fromisoformat(str(text).replace("Z", "+00:00").replace(" UTC", "").strip()[:19])
        except ValueError:
            return None
    detected_dates = [d for s in samples if s.get("detected") for d in [when(s.get("first_seen"))] if d]
    earliest_bad = min(detected_dates) if detected_dates else None
    for s in samples:
        if s.get("detected") or not s.get("assessed"):
            continue
        first = when(s.get("first_seen"))
        if s.get("whitelisted"):
            s["noise"], s["noise_reason"] = "benign_common_file", "whitelisted by Hybrid Analysis"
        elif first and earliest_bad and (earliest_bad - first).days >= BENIGN_AGE_DAYS:
            s["noise"] = "benign_common_file"
            s["noise_reason"] = (f"no detections; first seen {first.date()}, "
                                 f"{(earliest_bad - first).days // 365}+ years before the earliest detected sample")
        else:
            s["noise"], s["noise_reason"] = "no_detections", "no source flags this file"
    samples.sort(key=lambda s: bool(s.get("noise")))   # stable: keeps the order within each group


def merge_samples(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per sha256: families / names / verdicts / sources / links merged, earliest first_seen."""
    merged: dict[str, dict[str, Any]] = {}
    for r in rows:
        m = merged.setdefault(r["sha256"], {"sha256": r["sha256"], "families": [], "names": [], "verdicts": {},
                                            "sources": [], "links": {}, "relations": []})
        detected = True if r.get("source") in _MALWARE_ONLY_SOURCES else r.get("detected")
        if detected is not None:
            m["assessed"] = True
            m["detected"] = bool(m.get("detected")) or bool(detected)
        if r.get("whitelisted"):
            m["whitelisted"] = True
        _add(m["families"], str(r.get("family") or "").strip(" ./") or None)
        _add(m["names"], r.get("name"))
        if r.get("verdict"):
            m["verdicts"][r["source"]] = r["verdict"]
        if r["source"] not in m["sources"]:
            m["sources"].append(r["source"])
        if r.get("link"):
            m["links"].setdefault(r["source"], r["link"])
        _add(m["relations"], r.get("relation"))
        for key, pick in (("first_seen", min), ("last_seen", max)):
            if r.get(key):
                m[key] = pick(str(m.get(key) or r[key]), str(r[key]))
    out = []
    for m in merged.values():
        # plain-text copies first: the console renderer shows scalars, not lists
        flat = {"sha256": m["sha256"], "family": ", ".join(m["families"][:3]) or None,
                "name": (m["names"] or [None])[0], "seen_by": "+".join(m["sources"])}
        out.append({k: v for k, v in {**flat, **m}.items() if v not in (None, "", [], {}) or k == "detected"})
    # seen by most sources first, then newest
    out.sort(key=lambda m: (len(m.get("sources") or []), str(m.get("last_seen") or m.get("first_seen") or "")),
             reverse=True)
    return out


class SampleToolsMixin:
    def similar_samples(self, kind: str, value: str, sources: list[str] | None = None, limit: int = 25,
                        defang: bool = False, fresh: bool = False) -> dict[str, Any]:
        """Samples sharing an attribute with a file, from MalwareBazaar, Hybrid Analysis and Triage
        (each that supports the kind and has a key).  One call per source, cached 24 h."""
        def run() -> dict[str, Any]:
            import hashlib as _h
            from stealthops import cache
            from stealthops.enrichment.providers import abusech, hybridanalysis, triage
            self._refresh_keys()
            k = str(kind or "").strip().lower()
            text = str(value or "").strip()
            target = f"{k}:{text}"
            if k not in SIMILAR_KINDS or not text:
                return self._envelope("similar_samples", target,
                                      error=f"kind must be one of: {', '.join(sorted(SIMILAR_KINDS))}; value required")
            cap = max(1, min(int(limit or 25), 100))
            plan = {src: sk for src, sk in SIMILAR_KINDS[k].items() if not sources or src in sources}
            skipped = [{"source": s, "reason": "missing_api_key"} for s in plan
                       if not self.manager._keys.get(_SOURCE_KEY[s])]
            fns = {
                "malwarebazaar": lambda key, sk: abusech.bazaar_search(sk, text, key, limit=cap),
                "hybridanalysis": lambda key, sk: hybridanalysis.search_terms(sk, text, key),
                "triage": lambda key, sk: dict(triage.search(f"{sk}:{text}", key, limit=cap,
                                                                   enrich_count=triage.ENRICH_SAMPLES), source="triage"),
            }
            results: dict[str, Any] = {}
            rows: list[dict[str, Any]] = []
            warnings: list[str] = []
            for src, sk in plan.items():
                if not self.manager._keys.get(_SOURCE_KEY[src]):
                    continue
                ck = _h.sha256(f"{sk}\x00{text}".encode()).hexdigest()
                hit = None if fresh else cache.get(ck, f"samples:{src}", ttl=86400)
                if hit:
                    payload, cached_at = hit[0], hit[1]
                else:
                    payload = self._keyed_call(_SOURCE_KEY[src], lambda key, src=src, sk=sk: fns[src](key, sk))
                    cached_at = None
                    if not payload.get("error"):
                        cache.put(ck, f"samples:{src}", payload)
                err = payload.get("error")
                if err:
                    warnings.append(f"{src}: {err}")
                results[src] = {"ok": not err, "class": "passive-third-party", "cached_at": cached_at, "error": err,
                                "data": {kk: vv for kk, vv in payload.items() if kk not in ("source", "error")}}
                rows += [dict(r, relation=f"shares {k} {text[:80]} ({src})") for r in _sample_rows(src, payload)][:cap]
            samples = merge_samples(rows)
            found = [ent._entity("hash", s["sha256"], ",".join(s["sources"]), (s.get("relations") or [""])[0],
                                 first_seen=s.get("first_seen"), link=next(iter(s.get("links", {}).values()), None))
                     for s in samples]
            if k in ("family", "tag"):
                warnings.append("family and tag searches are broad: they list unrelated operators' samples")
            return self._envelope("similar_samples", target, target_type="pivot",
                                  results={"similar_samples": {"ok": True, "class": "summary",
                                                               "data": {"kind": k, "value": text,
                                                                        "sample_count": len(samples),
                                                                        "samples": samples}}, **results},
                                  entities=found, warnings=warnings, skipped=skipped, defang=defang)
        return self._safe("similar_samples", f"{kind}:{value}", run)

    def malware_contacts(self, target: str, defang: bool = False, fresh: bool = False) -> dict[str, Any]:
        """Which malware samples contacted, were downloaded from, or link to a domain / IP / URL:
        VirusTotal (communicating / downloaded / referrer files), Hybrid Analysis, Triage, AlienVault OTX
        (files seen contacting it), ThreatFox and URLhaus, side by side, samples merged per hash.  Passive (never contacts the target)."""
        def run() -> dict[str, Any]:
            from stealthops import noise
            from stealthops.service import _SUBCALL
            from stealthops.utils import refang
            from urllib.parse import urlparse
            self._refresh_keys()
            clean = refang(str(target or "").strip())
            kind = ent.classify(clean)
            if kind not in ("ip", "domain", "url"):
                return self._envelope("malware_contacts", clean, error="target must be a domain, IP or URL")
            host = (urlparse(clean).hostname or clean) if kind == "url" else clean

            def sub(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
                _SUBCALL.set(True)
                return fn()
            jobs: dict[str, Callable[[], dict[str, Any]]] = {
                "lookup": lambda: self.lookup(clean, providers=["hybridanalysis", "triage", "abusech", "otx"],
                                      fresh=fresh)}
            if self.manager._keys.get("virustotal"):
                jobs["virustotal"] = lambda: self.vt_relations(host, None, limit=20, fresh=fresh)
            with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
                futs = {n: pool.submit(contextvars.copy_context().run, sub, fn) for n, fn in jobs.items()}
                envs = {n: f.result() for n, f in futs.items()}
            results: dict[str, Any] = {}
            warnings: list[str] = []
            skipped = list(envs["lookup"].get("skipped") or [])
            if "virustotal" not in envs:
                skipped.append({"provider": "virustotal", "reason": "missing_api_key"})
            rows: list[dict[str, Any]] = []
            other: list[dict[str, Any]] = []
            for name, env in envs.items():
                results.update({(f"virustotal_{k}" if name == "virustotal" else k): v
                                for k, v in (env.get("results") or {}).items()})
                warnings.extend(f"{name}: {w}" for w in env.get("warnings") or [])
                if env.get("error"):
                    warnings.append(f"{name}: {env['error']}")
                for e in env.get("entities") or []:
                    if e.get("type") == "hash" and len(str(e.get("value"))) == 64:
                        rows.append({"sha256": str(e["value"]).lower(), "source": e.get("source"),
                                     "relation": e.get("relation"), "first_seen": e.get("first_seen"),
                                     "last_seen": e.get("last_seen"), "link": e.get("link")})
                    else:
                        other.append(e)
            for src in ("hybridanalysis", "triage"):
                data = (results.get(src) or {}).get("data") or {}
                rows += _sample_rows(src, data)
            otx_data = (results.get("otx") or {}).get("data") or {}
            for r in otx_data.get("malware_samples") or []:
                labels = list(dict.fromkeys(str(x) for x in (r.get("detections") or {}).values() if x))
                rows.append({"sha256": str(r.get("sha256") or "").lower(), "source": "otx",
                             "first_seen": r.get("seen"), "family": labels[0] if labels else None,
                             "verdict": f"{len(labels)} AV label(s)" if labels else None,
                             # OTX shows four engines; an empty answer may mean "not scanned", not clean
                             "detected": True if labels else None,
                             "link": f"https://otx.alienvault.com/indicator/file/{r.get('sha256')}"})
            rows = [r for r in rows if len(r.get("sha256") or "") == 64]
            for key, block in results.items():  # VT relation items carry the threat label and names
                if key.startswith("virustotal_"):
                    for item in ((block or {}).get("data") or {}).get("items") or []:
                        sha = str(item.get("sha256") or "").lower()
                        if len(sha) == 64:
                            vt_bad = item.get("malicious")
                            rows.append({"sha256": sha, "source": "virustotal", "family": item.get("threat_label"),
                                         "name": item.get("name"), "first_seen": item.get("first_submission"),
                                         "link": item.get("link"),
                                         "verdict": item.get("detections") and f"{item['detections']} engines",
                                         "detected": (None if vt_bad is None else
                                                      bool(vt_bad or item.get("suspicious")))})
            samples = merge_samples(rows)
            tag_benign(samples)
            noisy = [s for s in samples if s.get("noise")]
            data_ach = (results.get("abusech") or {}).get("data") or {}
            families: dict[str, int] = {}
            for s in samples:
                if s.get("noise"):
                    continue
                for f in s.get("families") or []:
                    families[f] = families.get(f, 0) + 1
            for f in data_ach.get("malware_families") or []:
                families.setdefault(f, 0)
            summary = {
                "sample_count": len(samples),
                "detected_count": sum(1 for s in samples if s.get("detected")),
                "likely_benign": len(noisy),
                "by_source": {src: sum(1 for s in samples if src in s.get("sources", [])) for src in
                              ("virustotal", "hybridanalysis", "triage", "otx") if any(src in s.get("sources", []) for s in samples)},
                "families": dict(sorted(families.items(), key=lambda kv: -kv[1])[:10]),
                "threatfox_iocs": data_ach.get("threatfox_ioc_count"), "urlhaus_urls": len(data_ach.get("urlhaus_urls") or []),
                "feodo_listed": data_ach.get("feodo_listed"),
                # dates of the samples that matter: benign / undetected files left out
                "first_seen": min((s["first_seen"] for s in samples if s.get("first_seen") and not s.get("noise")),
                                  default=None),
                "last_seen": max((s.get("last_seen") or s.get("first_seen") for s in samples
                                  if (s.get("last_seen") or s.get("first_seen")) and not s.get("noise")), default=None),
                "samples": samples[:50],
            }
            if noisy:
                warnings.append(f"{len(noisy)} file(s) no source flags as malicious (noise benign_common_file / "
                                "no_detections, listed last): generic files many servers serve are not a link")
            if kind == "ip" and noise.cdn_for_ip(host):
                warnings.insert(0, f"{host} is shared CDN space ({noise.cdn_for_ip(host)}): samples that contacted it "
                                   "are unrelated to each other")
            elif len(samples) - len(noisy) >= 40:
                warnings.insert(0, "many samples: a popular or shared name/IP is contacted by unrelated malware; "
                                   "weigh families and dates, not the count")
            found = []
            for s in samples:
                item = ent._entity("hash", s["sha256"], ",".join(s["sources"]), (s.get("relations") or
                                   ["sandbox sample that contacted this"])[0],
                                   first_seen=s.get("first_seen"), last_seen=s.get("last_seen"),
                                   link=next(iter(s.get("links", {}).values()), None))
                if s.get("noise"):
                    item["noise"], item["noise_reason"] = s["noise"], s.get("noise_reason")
                found.append(item)
            found += [e for e in other if str(e.get("value")).lower() != clean.lower()]
            return self._envelope("malware_contacts", clean, target_type=kind,
                                  results={"malware_contacts": {"ok": True, "class": "summary",
                                                                "data": {k: v for k, v in summary.items()
                                                                         if v not in (None, [], {})}}, **results},
                                  entities=found, warnings=warnings, skipped=skipped, defang=defang)
        return self._safe("malware_contacts", target, run)
