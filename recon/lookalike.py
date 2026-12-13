"""Generate names that look like a domain (typosquats, homoglyphs, TLD
swaps, bit flips, brand-plus-keyword), so a defender can see which ones
are registered, where they point, and how phishy each name looks."""

import string

KEYBOARD = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"],
              "e": ["3"], "a": ["4"], "s": ["5"], "m": ["rn"], "w": ["vv"], "g": ["q"],
              "b": ["d"], "d": ["b", "cl"], "u": ["v"], "n": ["m"]}
TLDS = ["com", "net", "org", "co", "io", "app", "dev", "xyz", "info", "online", "site",
        "shop", "store", "live", "support", "us", "biz"]
KEYWORDS = ["login", "secure", "verify", "account", "support", "help", "update", "auth",
            "signin", "pay", "billing", "wallet"]
ALPHABET = string.ascii_lowercase + string.digits + "-"


def _neighbours(c: str) -> str:
    for row in KEYBOARD:
        i = row.find(c)
        if i >= 0:
            return row[max(i - 1, 0):i] + row[i + 1:i + 2]
    return ""


def split(domain: str) -> tuple[str, str]:
    """('example', 'com') from 'example.com'; keeps two-part suffixes
    such as co.uk together."""
    parts = domain.lower().split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    return ".".join(parts[:-1]), parts[-1]


def generate(domain: str) -> dict[str, str]:
    """Candidate -> the technique that produced it."""
    name, tld = split(domain)
    out: dict[str, str] = {}

    def add(label: str, kind: str, suffix: str = tld) -> None:
        label = label.strip("-")
        cand = f"{label}.{suffix}"
        if label and cand != domain and cand not in out and all(c in ALPHABET for c in label):
            out[cand] = kind

    for i in range(len(name)):
        add(name[:i] + name[i + 1:], "omission")
        add(name[:i] + name[i] + name[i:], "repetition")
        if i + 1 < len(name):
            add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "transposition")
        for c in _neighbours(name[i]):
            add(name[:i] + c + name[i + 1:], "adjacent key")
        for g in HOMOGLYPHS.get(name[i], []):
            add(name[:i] + g + name[i + 1:], "homoglyph")
        for bit in range(8):
            c = chr(ord(name[i]) ^ (1 << bit))
            if c in string.ascii_lowercase + string.digits:
                add(name[:i] + c + name[i + 1:], "bit flip")
        if 0 < i:
            add(name[:i] + "-" + name[i:], "hyphenation")
    for t in TLDS:
        if t != tld:
            add(name, "tld swap", t)
    for k in KEYWORDS:
        add(f"{name}-{k}", "brand + keyword")
        add(f"{k}-{name}", "brand + keyword")
    return out
