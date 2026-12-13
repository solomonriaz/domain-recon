"""Score a hostname with the model from phishing-url-edge
(github.com/solomonriaz/phishing-url-edge): hashed character n-grams into
int8 logistic regression. phish_model.json is a copy of that repo's
model/model.json, and this file repeats its feature code exactly."""

import base64
import json
import math
import pathlib

_MODEL = json.loads((pathlib.Path(__file__).parent / "phish_model.json").read_text())
_W = base64.b64decode(_MODEL["weights_int8_base64"])
_BUCKETS, _NGRAMS = _MODEL["buckets"], tuple(_MODEL["ngrams"])


def _fnv1a(data: bytes) -> int:
    h = 0x811C9DC5
    for byte in data:
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _tokens(host: str) -> list[str]:
    padded = "^" + host + "$"
    out = [padded[i:i + n] for n in _NGRAMS for i in range(len(padded) - n + 1)]
    labels = host.split(".")
    out += ["tld=" + labels[-1], "labels=" + str(min(len(labels), 6)),
            "len=" + str(min(len(host) // 8, 8)),
            "digits=" + str(min(sum(c.isdigit() for c in host), 6)),
            "hyphens=" + str(min(host.count("-"), 4))]
    return out


def score(host: str) -> float:
    """Probability-like phishing score in [0, 1] from the name alone."""
    host = host.lower().removeprefix("www.").rstrip(".")
    slots = {_fnv1a(t.encode()) % _BUCKETS for t in _tokens(host)}
    z = _MODEL["bias"] + sum(int.from_bytes(_W[s:s + 1], "little", signed=True) for s in slots) * _MODEL["scale"]
    return 1 / (1 + math.exp(-z))
