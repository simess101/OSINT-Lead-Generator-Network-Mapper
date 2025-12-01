from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

from neo4j import GraphDatabase, Session
from neo4j.exceptions import Neo4jError


class Neo4jLoader:
    """
    Very small convenience wrapper around the Neo4j driver,
    with a schema bootstrapper that is tolerant of 'already exists'
    errors and a few merge/link helpers used by the ETL.
    """

    def __init__(self, uri: str, user: str, password: str):
        if not uri or not user or not password:
            raise ValueError("NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD must be set")
        self._driver = GraphDatabase.driver(uri, auth=(user, password))

    # ------------- lifecycle -----------------

    def session(self) -> Session:
        return self._driver.session()

    def close(self):
        self._driver.close()

    # ------------- schema --------------------

    def ensure_schema(self, schema_path: str):
        """
        Execute the Cypher statements in the given file.
        - Split on ';'
        - Ignore blank statements
        - Ignore any 'already exists' errors so the script is idempotent.
        """
        with open(schema_path, "r", encoding="utf-8") as f, self.session() as s:
            statements = [stmt.strip() for stmt in f.read().split(";") if stmt.strip()]
            for stmt in statements:
                def _run(tx, q):
                    try:
                        tx.run(q)
                    except Neo4jError as e:
                        # Allow re-runs when constraints/indexes already exist
                        if any(code in e.code for code in (
                            "Neo.ClientError.Schema.IndexAlreadyExists",
                            "Neo.ClientError.Schema.IndexWithNameAlreadyExists",
                            "Neo.ClientError.Schema.ConstraintAlreadyExists",
                            "Neo.ClientError.Schema.ConstraintWithNameAlreadyExists",
                        )):
                            return
                        raise
                s.execute_write(_run, stmt)

    # ------------- merge/link helpers --------

    def merge_domain(self, s: Session, fqdn: str, zone: Optional[str] = None):
        """
        Create (or keep) a Domain node.
        Optionally persist a precomputed 'zone' (e.g., '.vcu.edu') for faster filtering.
        """
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (d:Domain {fqdn: $fqdn})
                ON CREATE SET d.created_at = datetime()
                SET d.updated_at = datetime()
                FOREACH (_ IN CASE WHEN $zone IS NULL THEN [] ELSE [1] END |
                    SET d.zone = $zone
                )
                """,
                fqdn=fqdn,
                zone=zone,
            )
        )

    def link_domain_ip(self, s: Session, fqdn: str, ip: str):
        """
        MERGE a domain -> ip edge (RESOLVES_TO).
        """
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (d:Domain {fqdn: $fqdn})
                MERGE (i:IP {addr: $ip})
                ON CREATE SET i.created_at = datetime()
                SET i.updated_at = datetime()
                MERGE (d)-[r:RESOLVES_TO]->(i)
                ON CREATE SET r.created_at = datetime()
                """,
                fqdn=fqdn,
                ip=ip,
            )
        )

    def link_domain_cert(
        self,
        s: Session,
        fqdn: str,
        sha256: str,
        common_name: Optional[str],
        issuer: Optional[str],
        not_before: Optional[str],
        not_after: Optional[str],
    ):
        """
        MERGE a domain -> certificate edge (HAS_CERT) and basic cert attributes.
        Dates are accepted as text; if present we persist them as strings and leave
        them available for later conversion to temporal types if desired.
        """
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (d:Domain {fqdn: $fqdn})
                MERGE (c:Cert {sha256: $sha256})
                ON CREATE SET c.created_at = datetime()
                SET
                  c.cn         = coalesce($cn, c.cn),
                  c.issuer     = coalesce($issuer, c.issuer),
                  c.not_before = coalesce($nb, c.not_before),
                  c.not_after  = coalesce($na, c.not_after),
                  c.updated_at = datetime()
                MERGE (d)-[r:HAS_CERT]->(c)
                ON CREATE SET r.created_at = datetime()
                SET
                  r.not_before = coalesce($nb, r.not_before),
                  r.not_after  = coalesce($na, r.not_after)
                """,
                fqdn=fqdn,
                sha256=sha256,
                cn=common_name,
                issuer=issuer,
                nb=not_before,
                na=not_after,
            )
        )

    # Optional extras (only if you need them now). Safe to keep or remove.

    def merge_org(self, s: Session, name: str):
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (o:Org {name: $name})
                ON CREATE SET o.created_at = datetime()
                SET o.updated_at = datetime()
                """,
                name=name,
            )
        )

    def link_cert_org(self, s: Session, sha256: str, org_name: str, rel_type: str = "ISSUED_BY"):
        """
        Connect Cert to Org as either :ISSUED_BY or :SUBJECT_ORG, etc.
        """
        if rel_type not in ("ISSUED_BY", "SUBJECT_ORG", "COVERS"):
            raise ValueError("rel_type must be one of: ISSUED_BY, SUBJECT_ORG, COVERS")
        s.execute_write(
            lambda tx: tx.run(
                f"""
                MERGE (c:Cert {{sha256: $sha256}})
                MERGE (o:Org  {{name: $org}})
                MERGE (c)-[:{rel_type}]->(o)
                """,
                sha256=sha256,
                org=org_name,
            )
        )

    def merge_txt(self, s: Session, value: str, kind: str):
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (t:TXT {value: $value, kind: $kind})
                ON CREATE SET t.created_at = datetime()
                SET t.updated_at = datetime()
                """,
                value=value,
                kind=kind,
            )
        )

    def link_domain_txt(self, s: Session, fqdn: str, value: str, kind: str):
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (d:Domain {fqdn: $fqdn})
                MERGE (t:TXT {value: $value, kind: $kind})
                MERGE (d)-[:HAS_TXT]->(t)
                """,
                fqdn=fqdn,
                value=value,
                kind=kind,
            )
        )

    def merge_asn(self, s: Session, number: int, holder: Optional[str] = None):
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (a:ASN {number: $asn})
                ON CREATE SET a.created_at = datetime()
                SET a.holder = coalesce($holder, a.holder),
                    a.updated_at = datetime()
                """,
                asn=number,
                holder=holder,
            )
        )

    def link_ip_asn(self, s: Session, ip: str, asn: int):
        s.execute_write(
            lambda tx: tx.run(
                """
                MERGE (i:IP {addr: $ip})
                MERGE (a:ASN {number: $asn})
                MERGE (i)-[:ANNOUNCED_BY]->(a)
                """,
                ip=ip,
                asn=asn,
            )
        )
