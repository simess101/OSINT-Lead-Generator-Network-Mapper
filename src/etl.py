import os
from dotenv import load_dotenv
from loaders.neo4j_loader import Neo4jLoader
from ingest.crtsh import fetch_crt_for_domain
from enrich.dns_enrich import (
    resolve_a, resolve_mx, resolve_ns, resolve_cname, resolve_txt, classify_txt
)
from enrich.asn_enrich import ip_to_asn
from utils.normalizers import norm_domain

def seed_list(path="samples/seeds.txt"):
    with open(path, "r", encoding="utf-8") as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]

def main():
    load_dotenv()
    neo = Neo4jLoader(os.getenv("NEO4J_URI"), os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD"))
    neo.ensure_schema("cypher/00_schema.cypher")

    with neo.session() as s:
        for seed in seed_list():
            sd = norm_domain(seed)
            if not sd:
                continue
            print(f"\n[ETL] Seed: {sd}")

            # --- 1) crt.sh certificates ---
            cert_rows = fetch_crt_for_domain(sd)
            cert_links = 0
            issuers_seen = 0
            for rec in cert_rows:
                fqdn = norm_domain(rec.get("fqdn", ""))
                if not fqdn:
                    continue
                s.execute_write(neo.merge_domain, fqdn)

                sha = rec.get("sha256")
                if sha:
                    s.execute_write(
                        neo.link_domain_cert,
                        fqdn, sha, rec.get("cn"), rec.get("issuer"),
                        rec.get("not_before"), rec.get("not_after")
                    )
                    cert_links += 1
                    # try to extract a simple org from issuer string
                    issuer = rec.get("issuer") or ""
                    if issuer:
                        # very light touch: split on ", O="
                        org = None
                        parts = [p.strip() for p in issuer.split(",")]
                        for p in parts:
                            if p.startswith("O="):
                                org = p[2:].strip()
                                break
                        if org:
                            s.execute_write(neo.link_cert_issuer_org, sha, org)
                            issuers_seen += 1
            print(f"[ETL] crt.sh rows: {len(cert_rows)} | HAS_CERT created: {cert_links} | issuer orgs: {issuers_seen}")

            # --- 2) DNS records for the seed (zone apex) ---
            # A/AAAA
            ips = resolve_a(sd)
            for ip in ips:
                s.execute_write(neo.link_domain_ip, sd, ip)
                asn, holder = ip_to_asn(ip)
                s.execute_write(neo.link_ip_asn, ip, asn, holder)
            print(f"[ETL] A/AAAA: {len(ips)}")

            # MX
            mxs = resolve_mx(sd)
            for pref, host in mxs:
                host = norm_domain(host)
                if host:
                    s.execute_write(neo.link_domain_mx, sd, host, pref)
            print(f"[ETL] MX: {len(mxs)}")

            # NS
            nss = resolve_ns(sd)
            for host in nss:
                host = norm_domain(host)
                if host:
                    s.execute_write(neo.link_domain_ns, sd, host)
            print(f"[ETL] NS: {len(nss)}")

            # CNAME (for apex often none, but do it anyway)
            cname = resolve_cname(sd)
            if cname:
                cname = norm_domain(cname)
                if cname:
                    s.execute_write(neo.link_domain_cname, sd, cname)
            print(f"[ETL] CNAME: {1 if cname else 0}")

            # TXT (SPF/DMARC/DKIM/Other)
            txts = resolve_txt(sd)
            for t in txts:
                kind = classify_txt(t)
                s.execute_write(neo.link_domain_txt, sd, t, kind)
            print(f"[ETL] TXT: {len(txts)} (SPF/DMARC/DKIM classified)")

    neo.close()
    print("\n[DONE] ETL complete.")

if __name__ == "__main__":
    main()