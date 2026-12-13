"""Active checks: one HTTPS request to the site and its TLS certificate.
Only run with --active, since this contacts the target directly."""

import socket
import ssl
import urllib.error
import urllib.request

from recon.net import USER_AGENT

SIGNATURES = {
    "Cloudflare": ["cf-ray", "server: cloudflare"],
    "Vercel": ["x-vercel-id", "server: vercel"],
    "Netlify": ["x-nf-request-id", "server: netlify"],
    "Fastly": ["x-served-by: cache-", "fastly"],
    "Akamai": ["akamai", "x-akamai"],
    "Amazon CloudFront": ["x-amz-cf-id", "cloudfront"],
    "GitHub Pages": ["server: github.com"],
    "nginx": ["server: nginx"],
    "Apache": ["server: apache"],
    "Next.js": ["x-powered-by: next.js", "x-nextjs"],
    "PHP": ["x-powered-by: php"],
    "Express": ["x-powered-by: express"],
    "WordPress": ["wp-json", "x-pingback"],
    "Shopify": ["x-shopid", "x-shopify"],
}
SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]


def fingerprint(domain: str, timeout: float = 15) -> dict:
    req = urllib.request.Request(f"https://{domain}/", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            status, final = r.status, r.geturl()
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()}
        status, final = err.code, err.geturl()
    except Exception as err:  # network errors are a result, not a crash
        return {"error": f"{type(err).__name__}: {err}"}
    blob = "\n".join(f"{k}: {v}".lower() for k, v in headers.items())
    tech = sorted(name for name, marks in SIGNATURES.items() if any(m in blob for m in marks))
    return {"status": status, "final_url": final, "server": headers.get("server"),
            "technologies": tech,
            "missing_security_headers": [h for h in SECURITY_HEADERS if h not in headers]}


def certificate(domain: str, timeout: float = 10) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except Exception as err:
        return {"error": f"{type(err).__name__}: {err}"}
    issuer = dict(x[0] for x in cert.get("issuer", []))
    return {"issuer": issuer.get("organizationName"), "tls_version": version,
            "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
            "names": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:50]}
