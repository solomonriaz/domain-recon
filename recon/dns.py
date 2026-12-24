"""DNS over HTTPS (Cloudflare's JSON API), so lookups need no extra
packages and never touch the target's own servers."""

import re
import urllib.parse

from recon.net import get_json

DOH = "https://cloudflare-dns.com/dns-query?name={}&type={}"
TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA"]


def _text(data: str) -> str:
    """The text of a TXT record. A long one comes in several quoted parts that belong together."""
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data


def query(name: str, rtype: str) -> list[str]:
    data = get_json(DOH.format(urllib.parse.quote(name), rtype),
                    headers={"Accept": "application/dns-json"}) or {}
    want = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}[rtype]
    return [_text(a["data"]) if rtype == "TXT" else a["data"]
            for a in data.get("Answer", []) if a.get("type") == want]


def exists(name: str) -> bool:
    """True if the name has NS or A records (a registered, live domain)."""
    return bool(query(name, "NS") or query(name, "A"))


def records(domain: str) -> dict[str, list[str]]:
    return {t: query(domain, t) for t in TYPES}


def email_security(domain: str, txt: list[str]) -> dict:
    """SPF and DMARC policy, read from TXT records, with plain findings."""
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    dmarc_txt = query("_dmarc." + domain, "TXT")
    dmarc = next((t for t in dmarc_txt if t.lower().startswith("v=dmarc1")), None)
    policy = None
    if dmarc:
        tags = dict(p.strip().split("=", 1) for p in dmarc.split(";") if "=" in p)
        policy = tags.get("p", "").lower() or None
    findings = []
    if not spf:
        findings.append("no SPF record: anyone can claim to send mail from this domain")
    elif spf.lower().split()[-1] in ("+all", "all"):  # without a sign, it means +
        findings.append(f"SPF ends in {spf.split()[-1]}, which allows every sender")
    elif spf.rstrip().endswith("?all"):
        findings.append("SPF ends in ?all (neutral), which does not reject spoofed mail")
    if not dmarc:
        findings.append("no DMARC record: receivers get no policy for spoofed mail")
    elif policy == "none":
        findings.append("DMARC policy is p=none (monitor only)")
    return {"spf": spf, "dmarc": dmarc, "dmarc_policy": policy, "findings": findings}
