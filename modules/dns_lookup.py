"""
DNS record lookup module, including SPF/DMARC presence checks.

Requires: pip install dnspython
"""

import dns.resolver


RECORD_TYPES = ["A", "MX", "TXT", "NS"]


def get_dns_records(domain: str) -> dict:
    records = {}
    for rtype in RECORD_TYPES:
        records[rtype] = _resolve(domain, rtype)

    records["SPF"] = _check_spf(records.get("TXT", []))
    records["DMARC"] = _check_dmarc(domain)
    return records


def _resolve(domain: str, rtype: str):
    try:
        answers = dns.resolver.resolve(domain, rtype)
        return [str(r).strip('"') for r in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return {"error": "domain does not exist"}
    except Exception as e:
        return {"error": str(e)}


def _check_spf(txt_records) -> dict:
    if isinstance(txt_records, dict):  # error case
        return {"present": False, "detail": "could not retrieve TXT records"}
    spf = [r for r in txt_records if r.startswith("v=spf1")]
    return {"present": bool(spf), "record": spf[0] if spf else None}


def _check_dmarc(domain: str) -> dict:
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        records = [str(r).strip('"') for r in answers]
        dmarc = [r for r in records if r.startswith("v=DMARC1")]
        return {"present": bool(dmarc), "record": dmarc[0] if dmarc else None}
    except dns.resolver.NoAnswer:
        return {"present": False, "record": None}
    except dns.resolver.NXDOMAIN:
        return {"present": False, "record": None}
    except Exception as e:
        return {"present": False, "error": str(e)}
