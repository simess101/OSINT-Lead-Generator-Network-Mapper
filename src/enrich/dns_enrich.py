import dns.resolver
import dns.exception
from typing import List, Tuple, Dict, Optional

def _safe_query(name: str, rtype: str, timeout: float = 3.0):
    try:
        return dns.resolver.resolve(name, rtype, lifetime=timeout)
    except (dns.exception.DNSException, TimeoutError, OSError):
        return []

def resolve_a(domain: str) -> List[str]:
    ips = set()
    for rtype in ("A", "AAAA"):
        for r in _safe_query(domain, rtype):
            try:
                ips.add(r.address)
            except Exception:
                pass
    return sorted(ips)

def resolve_mx(domain: str) -> List[Tuple[int, str]]:
    out = []
    for r in _safe_query(domain, "MX"):
        try:
            out.append((int(r.preference), str(r.exchange).rstrip(".")))
        except Exception:
            pass
    return sorted(out)

def resolve_ns(domain: str) -> List[str]:
    return sorted({str(r.target).rstrip(".") for r in _safe_query(domain, "NS")})

def resolve_cname(domain: str) -> Optional[str]:
    ans = _safe_query(domain, "CNAME")
    for r in ans:
        try:
            return str(r.target).rstrip(".")
        except Exception:
            pass
    return None

def resolve_txt(domain: str) -> List[str]:
    vals = []
    for r in _safe_query(domain, "TXT"):
        try:
            # r.strings may be bytes chunks; join and decode
            if hasattr(r, "strings") and r.strings:
                s = b"".join(r.strings).decode("utf-8", "ignore")
            else:
                s = str(r).strip('"')
            vals.append(s)
        except Exception:
            pass
    return vals

def classify_txt(value: str) -> str:
    v = value.lower()
    if v.startswith("v=spf1"):
        return "SPF"
    if v.startswith("v=dmarc1"):
        return "DMARC"
    if "dkim" in v or v.startswith("k=rsa; p="):
        return "DKIM"
    return "OTHER"
