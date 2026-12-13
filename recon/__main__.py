"""domain-recon: map a domain's public infrastructure.

    python -m recon example.com                  # passive only
    python -m recon example.com --active         # also fetch the site and its certificate
    python -m recon example.com --lookalikes     # check typosquats and score them
    python -m recon example.com --json out.json  # save the full report

Passive mode sends nothing to the target: DNS goes through Cloudflare's
resolver, certificates come from crt.sh, registration from RDAP and
hosting networks from RIPEstat.
"""

import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor

from recon import ct, dns, http, lookalike, phish, rdap

DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def section(title: str) -> None:
    print(f"\n{title}\n{'-' * len(title)}")


def run(domain: str, active: bool, lookalikes: bool, workers: int) -> dict:
    report: dict = {"domain": domain}
    with ThreadPoolExecutor(4) as pool:
        f_dns = pool.submit(dns.records, domain)
        f_ct = pool.submit(ct.subdomains, domain)
        f_rdap = pool.submit(rdap.domain, domain)
        report["dns"] = f_dns.result()
        report["email_security"] = dns.email_security(domain, report["dns"]["TXT"])
        try:
            report["certificate_transparency"] = f_ct.result()
        except Exception as err:  # crt.sh is often slow; carry on without it
            report["certificate_transparency"] = {"error": str(err)}
        report["registration"] = f_rdap.result()

    ips = sorted(set(report["dns"]["A"] + report["dns"]["AAAA"]))
    with ThreadPoolExecutor(8) as pool:
        report["hosting"] = list(pool.map(rdap.ip_network, ips))
    report["name_phishing_score"] = round(phish.score(domain), 4)

    if active:
        report["http"] = http.fingerprint(domain)
        report["tls"] = http.certificate(domain)

    if lookalikes:
        cands = lookalike.generate(domain)
        with ThreadPoolExecutor(workers) as pool:
            live = dict(zip(cands, pool.map(dns.exists, cands)))
        own_ns = {n.lower().rstrip(".") for n in report["dns"]["NS"]}

        def describe(name: str) -> dict:
            a = dns.query(name, "A")
            ns = {n.lower().rstrip(".") for n in dns.query(name, "NS")}
            return {"domain": name, "technique": cands[name], "a": a,
                    "has_mx": bool(dns.query(name, "MX")), "nameservers": sorted(ns),
                    # Same name servers as the real domain usually means the
                    # brand registered it defensively.
                    "same_nameservers_as_original": bool(ns) and ns <= own_ns,
                    "phishing_score": round(phish.score(name), 4)}

        with ThreadPoolExecutor(workers) as pool:
            found = list(pool.map(describe, [n for n in cands if live[n]]))
        found.sort(key=lambda d: -d["phishing_score"])
        report["lookalikes"] = {"checked": len(cands), "registered": found}
    return report


def show(r: dict) -> None:
    print(f"domain-recon: {r['domain']}")
    section("DNS")
    for t, v in r["dns"].items():
        if v:
            print(f"  {t:<5} " + "\n        ".join(v[:8]) + (f"\n        (+{len(v) - 8} more)" if len(v) > 8 else ""))
    section("Email spoofing protection")
    es = r["email_security"]
    print(f"  SPF    {es['spf'] or '(none)'}")
    print(f"  DMARC  {es['dmarc'] or '(none)'}")
    for f in es["findings"]:
        print(f"  ! {f}")
    reg = r["registration"]
    section("Registration (RDAP)")
    if reg:
        print(f"  registrar  {reg['registrar']}\n  created    {reg['registered']}\n  expires    {reg['expires']}")
        print(f"  DNSSEC     {reg['dnssec']}\n  NS         {', '.join(reg['nameservers'])}")
    else:
        print("  no RDAP record found")
    section("Hosting")
    for h in r["hosting"]:
        print(f"  {h['ip']:<40} AS{h['asn']}  {h['as_name']}  {h['prefix']}")
    cts = r["certificate_transparency"]
    section("Certificate Transparency (crt.sh)")
    if "error" in cts:
        print(f"  unavailable: {cts['error']}")
    else:
        print(f"  source: {cts['source']}")
        print(f"  {cts['certificates']} certificates, {len(cts['subdomains'])} names, "
              f"{cts['first_certificate']} to {cts['latest_certificate']}")
        print("  issuers: " + ", ".join(f"{k} ({v})" for k, v in cts["issuers"].items()))
        for s in cts["subdomains"][:40]:
            print(f"    {s}")
        if len(cts["subdomains"]) > 40:
            print(f"    (+{len(cts['subdomains']) - 40} more, see --json)")
    if "http" in r:
        section("Website (active)")
        h, t = r["http"], r["tls"]
        if "error" in h:
            print(f"  {h['error']}")
        else:
            print(f"  HTTP {h['status']} -> {h['final_url']}\n  server {h['server']}")
            print(f"  technologies: {', '.join(h['technologies']) or 'none recognised'}")
            print(f"  missing security headers: {', '.join(h['missing_security_headers']) or 'none'}")
        if "error" not in t:
            print(f"  TLS {t['tls_version']}, issuer {t['issuer']}, valid until {t['not_after']}")
    print(f"\n  name phishing score: {r['name_phishing_score']:.3f}")
    if "lookalikes" in r:
        lk = r["lookalikes"]
        section(f"Registered lookalikes ({len(lk['registered'])} of {lk['checked']} checked)")
        for d in lk["registered"][:40]:
            owner = "same NS as original" if d["same_nameservers_as_original"] else ""
            print(f"  {d['phishing_score']:.3f}  {d['domain']:<36} {d['technique']:<16}"
                  f"{'MX ' if d['has_mx'] else '   '}{owner:<21}{', '.join(d['a'][:2])}")


def main() -> None:
    p = argparse.ArgumentParser(prog="domain-recon", description=__doc__.split("\n")[0])
    p.add_argument("domain")
    p.add_argument("--active", action="store_true", help="fetch the site and its TLS certificate")
    p.add_argument("--lookalikes", action="store_true", help="find registered typosquats")
    p.add_argument("--json", metavar="FILE", help="write the full report as JSON")
    p.add_argument("--workers", type=int, default=12, help="parallel DNS lookups (default 12)")
    a = p.parse_args()
    domain = a.domain.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    domain = domain.removeprefix("www.")
    if not DOMAIN.match(domain):
        sys.exit(f"not a domain name: {a.domain}")
    report = run(domain, a.active, a.lookalikes, a.workers)
    show(report)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\nsaved {a.json}")


if __name__ == "__main__":
    main()
