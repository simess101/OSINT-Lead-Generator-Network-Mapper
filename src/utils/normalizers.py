import idna, re

def norm_domain(d: str) -> str:
    d = d.strip().lower().rstrip(".")
    # Remove wildcard prefix like *.example.com
    if d.startswith("*."):
        d = d[2:]
    try:
        return idna.encode(d).decode("ascii")
    except Exception:
        # Fallback: return raw cleaned string if IDNA fails
        return d

def norm_email(e: str) -> str:
    e = e.strip().lower()
    return re.sub(r"\s+", "", e)
