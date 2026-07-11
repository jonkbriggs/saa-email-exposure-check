#!/usr/bin/env python3
"""SAA Email Exposure Check — a free, single-file domain email-security auditor.

Give it a domain; it reports the outside-in posture an attacker sees:
SPF, DMARC, DKIM, MTA-STS, DNSSEC, and the mail provider — with a 0-100 score
and specific fixes. No install, no dependencies beyond a DNS client (`dig` or
`nslookup`, already on macOS/Linux). Passive & read-only.

    python3 saa-exposure-check.py example.com
    python3 saa-exposure-check.py example.com --json

By Secure & Alert Systems Corp — https://www.secureandalert.com
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys

DKIM_SELECTORS = ("selector1", "selector2", "google", "default", "k1", "s1", "dkim", "mail", "smtp")


# ── DNS (shell out to dig, fall back to a public resolver, then nslookup) ──── #
def _dig(name: str, rtype: str) -> list[str]:
    if shutil.which("dig"):
        # System resolver first; fall back to Cloudflare (1.1.1.1) when it returns
        # nothing — some resolvers silently drop large TXT responses over UDP.
        for extra in ([], ["@1.1.1.1"], ["@8.8.8.8"]):
            try:
                out = subprocess.run(["dig", "+short", rtype, name, *extra],
                                     capture_output=True, text=True, timeout=8).stdout
                vals = [ln.strip() for ln in out.splitlines()
                        if ln.strip() and not ln.strip().startswith(";")]
                if vals:
                    return vals
            except Exception:
                continue
        return []
    if shutil.which("nslookup"):
        try:
            out = subprocess.run(["nslookup", "-type=" + rtype, name],
                                 capture_output=True, text=True, timeout=8).stdout
            vals = []
            for ln in out.splitlines():
                ln = ln.strip()
                if rtype == "TXT" and "text =" in ln:
                    vals.append(ln.split("text =", 1)[1].strip())
                elif rtype == "MX" and "mail exchanger" in ln:
                    vals.append(ln.split("=", 1)[1].strip())
            return vals
        except Exception:
            return []
    return []


def _txt(name: str) -> list[str]:
    # dig prints TXT as quoted, possibly multi-string chunks — join and de-quote.
    out = []
    for raw in _dig(name, "TXT"):
        out.append("".join(p.strip('"') for p in raw.split('" "')).strip('"'))
    return out


# ── checks (each returns a dict the report renders) ────────────────────────── #
def check_spf(domain: str) -> dict:
    spf = next((t for t in _txt(domain) if t.lower().startswith("v=spf1")), "")
    if not spf:
        return {"ok": False, "score": 0, "detail": "No SPF record",
                "fix": "Publish an SPF TXT record listing authorised senders, ending in -all."}
    low = spf.lower().rstrip()
    if low.endswith("+all"):
        return {"ok": False, "score": 2, "detail": f"SPF authorises ANY sender (+all): {spf}",
                "fix": "Replace '+all' with '-all' (hard fail) so only listed senders pass."}
    if low.endswith("-all"):
        return {"ok": True, "score": 25, "detail": f"SPF present, hard-fail (-all): {spf}", "fix": ""}
    if "~all" in low:
        return {"ok": True, "score": 18, "detail": f"SPF present, soft-fail (~all): {spf}",
                "fix": "Tighten '~all' to '-all' once you've confirmed all legitimate senders."}
    return {"ok": True, "score": 12, "detail": f"SPF present, no strict all-qualifier: {spf}",
            "fix": "End the SPF record with '-all' to enforce it."}


def check_dmarc(domain: str) -> dict:
    rec = next((t for t in _txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")), "")
    if not rec:
        return {"ok": False, "score": 0, "detail": "No DMARC record",
                "fix": "Publish _dmarc TXT 'v=DMARC1; p=none; rua=mailto:you@domain' then ramp to reject."}
    pol = ""
    for part in rec.split(";"):
        if part.strip().lower().startswith("p="):
            pol = part.split("=", 1)[1].strip().lower()
    if pol == "reject":
        return {"ok": True, "score": 30, "detail": f"DMARC enforced (p=reject): {rec}", "fix": ""}
    if pol == "quarantine":
        return {"ok": True, "score": 20, "detail": f"DMARC p=quarantine: {rec}",
                "fix": "Move to 'p=reject' once your reports look clean."}
    return {"ok": False, "score": 6, "detail": f"DMARC monitor-only (p=none): {rec}",
            "fix": "'p=none' does not block spoofing — ramp to quarantine, then reject."}


def check_dkim(domain: str) -> dict:
    for sel in DKIM_SELECTORS:
        for t in _txt(f"{sel}._domainkey.{domain}"):
            if "v=dkim1" in t.lower() or "p=" in t.lower():
                return {"ok": True, "score": 15, "detail": f"DKIM key found (selector '{sel}')", "fix": ""}
    return {"ok": False, "score": 0,
            "detail": "No DKIM at common selectors (a custom selector may still exist)",
            "fix": "Confirm DKIM signing is on at your mail provider; verify the selector name."}


def check_mta_sts(domain: str) -> dict:
    rec = next((t for t in _txt("_mta-sts." + domain) if t.lower().startswith("v=stsv1")), "")
    if rec:
        return {"ok": True, "score": 10, "detail": "MTA-STS present (TLS enforced in transit)", "fix": ""}
    return {"ok": False, "score": 0, "detail": "No MTA-STS record",
            "fix": "Publish an MTA-STS policy to force TLS on inbound mail (blocks downgrade attacks)."}


def check_dnssec(domain: str) -> dict:
    if _dig(domain, "DS"):
        return {"ok": True, "score": 10, "detail": "DNSSEC signed (DS record present)", "fix": ""}
    return {"ok": False, "score": 0, "detail": "No DNSSEC (no DS record)",
            "fix": "Enable DNSSEC at your registrar/DNS host to prevent DNS spoofing."}


def mail_provider(mx: list[str]) -> str:
    """Who hosts this domain's inbound mail — derived from the MX record (honest,
    definitive). Not a guess about cloud-identity tenants."""
    if not mx:
        return "No MX record (no inbound mail configured)"
    h = " ".join(m.lower() for m in mx)
    for needle, label in (
        ("mail.protection.outlook.com", "Microsoft 365 (Exchange Online)"),
        ("google.com", "Google Workspace"), ("googlemail", "Google Workspace"),
        ("pphosted.com", "Proofpoint"), ("proofpoint", "Proofpoint"),
        ("mimecast", "Mimecast"), ("messagelabs", "Symantec / MessageLabs"),
        ("barracuda", "Barracuda"), ("zoho", "Zoho Mail"),
        ("amazonaws", "Amazon SES / WorkMail"), ("awsapps", "Amazon WorkMail"),
        ("secureserver.net", "GoDaddy"), ("iphmx.com", "Cisco IronPort"),
    ):
        if needle in h:
            return label
    return mx[0]


def audit(domain: str) -> dict:
    checks = {
        "SPF": check_spf(domain),
        "DMARC": check_dmarc(domain),
        "DKIM": check_dkim(domain),
        "MTA-STS": check_mta_sts(domain),
        "DNSSEC": check_dnssec(domain),
    }
    score = min(100, sum(c["score"] for c in checks.values()))
    mx = [ln.split()[-1].rstrip(".") for ln in _dig(domain, "MX") if ln.split()]
    return {"domain": domain, "score": score, "checks": checks,
            "mx": mx, "provider": mail_provider(mx)}


# ── output ────────────────────────────────────────────────────────────────── #
_C = {"g": "\033[92m", "y": "\033[93m", "r": "\033[91m", "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}


def _color(txt, c, on):
    return f"{_C[c]}{txt}{_C['x']}" if on else txt


def render(res: dict, color: bool = True) -> str:
    s = res["score"]
    rating = ("STRONG", "g") if s >= 80 else ("MODERATE", "y") if s >= 50 else ("WEAK", "r")
    L = [_color("SAA Email Exposure Check", "b", color) + _color("  ·  secureandalert.com", "d", color),
         "=" * 52,
         f"Domain : {res['domain']}",
         f"Mail   : {res['provider']}" + (f"  ({res['mx'][0]})" if res["mx"] else ""),
         f"Score  : {_color(f'{s}/100  {rating[0]}', rating[1], color)}",
         "-" * 52]
    for name, c in res["checks"].items():
        mark = _color("PASS", "g", color) if c["ok"] else _color("FAIL", "r", color)
        L.append(f"[{mark}] {name}: {c['detail']}")
        if c["fix"]:
            L.append(_color(f"        fix: {c['fix']}", "d", color))
    L += ["-" * 52,
          _color("Passive, read-only. A full on-site + internal assessment goes far", "d", color),
          _color("deeper — Secure & Alert Systems Corp · www.secureandalert.com", "d", color)]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description="Free domain email-security exposure check by SAA.")
    ap.add_argument("domain", help="domain to check, e.g. example.com")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    a = ap.parse_args()
    dom = a.domain.strip().lower().lstrip("@").split("/")[0]
    if "." not in dom:
        print("error: give a domain like example.com", file=sys.stderr)
        return 2
    res = audit(dom)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(render(res, color=not a.no_color and sys.stdout.isatty()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
