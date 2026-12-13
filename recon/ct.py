"""Subdomains from Certificate Transparency logs.

crt.sh is tried first; it is often overloaded and answers with an HTML
error page, so on any failure the tool falls back to SSLMate's Cert
Spotter API (free tier, recent certificates only). The report names the
source that answered.
"""

import urllib.parse

from recon.net import get_json


def _collect(domain: str, certs: list[tuple[list[str], str, str]], source: str) -> dict:
    names, issuers, first, last = set(), {}, None, None
    for dns_names, issuer, seen in certs:
        for name in dns_names:
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                names.add(name)
        issuers[issuer] = issuers.get(issuer, 0) + 1
        if seen:
            first = min(first or seen, seen)
            last = max(last or seen, seen)
    return {"source": source, "certificates": len(certs), "subdomains": sorted(names),
            "issuers": dict(sorted(issuers.items(), key=lambda kv: -kv[1])[:8]),
            "first_certificate": first, "latest_certificate": last}


def _crtsh(domain: str) -> dict:
    data = get_json("https://crt.sh/?q=" + urllib.parse.quote("%." + domain) + "&output=json",
                    timeout=60, tries=2)
    if data is None:
        raise RuntimeError("crt.sh returned nothing")
    certs = []
    for c in data:
        issuer = c.get("issuer_name", "")
        org = next((p.split("=", 1)[1] for p in issuer.split(", ") if p.startswith("O=")), issuer)
        certs.append((c.get("name_value", "").split("\n"), org, c.get("not_before", "")[:10]))
    return _collect(domain, certs, "crt.sh")


def _certspotter(domain: str) -> dict:
    url = ("https://api.certspotter.com/v1/issuances?domain=" + urllib.parse.quote(domain) +
           "&include_subdomains=true&expand=dns_names&expand=issuer")
    data = get_json(url, timeout=30) or []
    certs = [(c.get("dns_names", []), (c.get("issuer") or {}).get("friendly_name", "?"),
              c.get("not_before", "")[:10]) for c in data]
    return _collect(domain, certs, "Cert Spotter (recent certificates only)")


def subdomains(domain: str) -> dict:
    try:
        return _crtsh(domain)
    except Exception as err:
        result = _certspotter(domain)
        result["crtsh_error"] = f"{type(err).__name__}: {err}"[:200]
        return result
