import requests, time

CRT_URL = "https://crt.sh/?q={q}&output=json"

def fetch_crt_for_domain(seed: str):
    """Return rows with keys: fqdn, sha256, cn, issuer, not_before, not_after"""
    resp = requests.get(CRT_URL.format(q=seed), timeout=30)
    if resp.status_code != 200 or not resp.text.strip():
        return []
    try:
        data = resp.json()
    except Exception:
        time.sleep(1.5)
        data = requests.get(CRT_URL.format(q=seed), timeout=30).json()

    out = []
    for row in data:
        sans = row.get("name_value","").split("\n")
        sha256 = row.get("sha256")
        for s in sans:
            out.append({
                "fqdn": s.strip().lower(),
                "sha256": sha256,
                "cn": row.get("common_name"),
                "issuer": row.get("issuer_name"),
                "not_before": row.get("not_before"),
                "not_after": row.get("not_after")
            })
    return out