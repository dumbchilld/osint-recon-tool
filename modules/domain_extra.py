"""
Extra domain intelligence: resolved IP + geolocation/ASN (via the free,
keyless ip-api.com endpoint) and a lightweight HTTP fingerprint (status
code, server header, redirect chain). All passive, no auth required by
any upstream service.
"""

import socket
import requests


def get_domain_extra(domain: str, timeout: int = 10) -> dict:
    ip = _resolve_ip(domain)
    geo = _geolocate(ip, timeout) if ip else None
    http_info = _fingerprint_http(domain, timeout)

    return {
        "resolved_ip": ip,
        "geolocation": geo,
        "http": http_info,
    }


def _resolve_ip(domain: str):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def _geolocate(ip: str, timeout: int) -> dict:
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,regionName,city,isp,org,as"},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "success":
            return {"available": False}
        return {
            "available": True,
            "country": data.get("country"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": data.get("as"),
        }
    except Exception as e:
        return {"available": False, "error": str(e)}


def _fingerprint_http(domain: str, timeout: int) -> dict:
    try:
        resp = requests.get(
            f"https://{domain}", timeout=timeout, allow_redirects=True,
            headers={"User-Agent": "osint-tool/1.0"},
        )
        return {
            "final_url": resp.url,
            "status_code": resp.status_code,
            "server_header": resp.headers.get("Server"),
            "powered_by": resp.headers.get("X-Powered-By"),
            "redirect_count": len(resp.history),
            "https_ok": True,
        }
    except Exception as e:
        return {"https_ok": False, "error": str(e)}
