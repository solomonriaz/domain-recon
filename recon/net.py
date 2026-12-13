"""Small HTTP helpers on the standard library: JSON GET with a timeout,
a fixed User-Agent and polite retries."""

import json
import time
import urllib.error
import urllib.request

USER_AGENT = "domain-recon/1.0 (+https://github.com/solomonriaz/domain-recon)"


def get_json(url: str, timeout: float = 20, tries: int = 3, headers: dict | None = None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json", **(headers or {})})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                # Some services answer 200 with an HTML error page when busy.
                if attempt == tries - 1:
                    raise RuntimeError(f"not JSON from {url.split('?')[0]}") from None
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            if err.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == tries - 1:
                raise
        time.sleep(2 ** attempt)
    return None
