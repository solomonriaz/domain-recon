# domain-recon

[![tests](https://github.com/solomonriaz/domain-recon/actions/workflows/tests.yml/badge.svg)](https://github.com/solomonriaz/domain-recon/actions/workflows/tests.yml)

Map a domain's public infrastructure from one command: DNS, mail-spoofing
protection, registration, hosting networks, certificates and subdomains,
the live site's stack and security headers, and registered lookalike
domains scored by a phishing model. Pure Python standard library, no API
keys.

```bash
python -m recon example.com                 # passive
python -m recon example.com --active        # + fetch the site and its TLS certificate
python -m recon example.com --lookalikes    # + find registered typosquats
python -m recon example.com --json out.json # full report as JSON
```

## What it checks

| Section | Source | Contacts the target? |
|---|---|---|
| DNS: A, AAAA, CNAME, MX, NS, TXT, CAA, SOA | Cloudflare DNS over HTTPS | No |
| SPF and DMARC, with plain-language findings | DNS | No |
| Registrar, created/expiry dates, DNSSEC, name servers | RDAP (rdap.org) | No |
| Hosting network (ASN, owner, prefix) for every IP | RIPEstat | No |
| Certificates and subdomains | crt.sh, falling back to Cert Spotter | No |
| HTTP status, server, recognised technologies, missing security headers | One HTTPS request | **Yes**, `--active` only |
| TLS version, issuer, expiry, names on the certificate | One TLS handshake | **Yes**, `--active` only |
| Registered lookalikes | Generated names + DNS | No |

**Lookalikes.** `recon/lookalike.py` generates candidates by omission,
repetition, transposition, adjacent keys, homoglyphs (`l`→`1`, `m`→`rn`),
bit flips, hyphenation, TLD swaps and brand-plus-keyword
(`brand-login.com`). It reports which are registered, whether they accept
mail (MX), and whether they use the **same name servers as the real
domain**, which usually means the brand registered them defensively.
Each name is scored with the hostname model from
[phishing-url-edge](https://github.com/solomonriaz/phishing-url-edge) (ROC-AUC
0.93 on hosts from unseen sites), copied into `recon/phish_model.json`.

On a large payment brand, 72 of 99 generated lookalikes were registered.
That is normal for big brands, and many are defensive or parked.

## Scope: infrastructure, not people

This tool only looks at domains and the machines behind them. It drops
contact details from RDAP on purpose, and has no username, email, phone,
face or address lookups. It is meant for defenders checking their own
domains, brand-protection teams, and incident responders looking at a
suspicious domain.

## Reading the results

- **A registered lookalike is not proof of phishing.** Check the score,
  the MX record and the name servers, then the site itself, before
  reporting anything.
- **The phishing score reads only the name.** It knows nothing about
  page content or reputation. It was trained on PhiUSIIL hostnames and
  has false positives (`github.com` scores 0.51).
- **Certificate data can be incomplete.** crt.sh is often overloaded.
  When it fails, the report says so and uses Cert Spotter, which returns
  only recent certificates.
- **Technology detection is header-based** and recognises a fixed list
  (`recon/http.py`). It misses anything that hides its headers.
- Lookalike checks send a few hundred DNS queries through Cloudflare's
  public resolver; `--workers` sets the parallelism.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q          # offline: lookalike generation and model parity
```

## License

MIT. The phishing model is from phishing-url-edge (MIT) and was trained
on the PhiUSIIL dataset (CC BY 4.0).
