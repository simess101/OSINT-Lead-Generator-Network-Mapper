from typing import Optional, Tuple
from ipwhois import IPWhois
from ipwhois.exceptions import IPDefinedError

def ip_to_asn(ip: str) -> Tuple[Optional[int], Optional[str]]:
    """
    Returns (asn_number, asn_description/provider) or (None, None) if unknown.
    Uses ipwhois (no API key needed; whois-based).
    """
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(asn_methods=["dns","whois"])
        asn = res.get("asn")
        holder = res.get("asn_description")
        if asn:
            try:
                return int(asn), holder
            except ValueError:
                pass
        return None, holder
    except IPDefinedError:
        # RFC1918 etc.
        return None, None
    except Exception:
        return None, None