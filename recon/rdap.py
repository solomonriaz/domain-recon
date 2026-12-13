"""Registration data from RDAP, the successor to WHOIS.

Only facts about the domain are kept: registrar, dates, status and name
servers. Contact entities (names, emails, addresses) are dropped on
purpose; this tool describes infrastructure, not people.
"""

from recon.net import get_json


def domain(name: str) -> dict | None:
    data = get_json("https://rdap.org/domain/" + name)
    if not data:
        return None
    events = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in data.get("events", [])}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            registrar = next((v[3] for v in vcard if v[0] == "fn"), None)
    return {
        "registrar": registrar,
        "registered": events.get("registration"),
        "expires": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "status": data.get("status", []),
        "nameservers": sorted(ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])),
        "dnssec": data.get("secureDNS", {}).get("delegationSigned"),
    }


def ip_network(ip: str) -> dict:
    """Hosting network for an IP address, from RIPEstat (covers all RIRs)."""
    data = (get_json(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}") or {}).get("data", {})
    asns = data.get("asns", [])
    return {"ip": ip, "prefix": data.get("resource"),
            "asn": asns[0]["asn"] if asns else None,
            "as_name": asns[0]["holder"] if asns else None}
