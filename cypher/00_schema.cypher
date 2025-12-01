// ===============================
// OSINT Leads – Neo4j Schema
// Safe to run repeatedly (IF NOT EXISTS)
// Avoids explicit names so we never collide with
// existing, previously-named indexes/constraints.
// ===============================

// ---------- Core node uniqueness ----------
CREATE CONSTRAINT IF NOT EXISTS
FOR (d:Domain) REQUIRE d.fqdn IS UNIQUE;

CREATE CONSTRAINT IF NOT EXISTS
FOR (i:IP) REQUIRE i.addr IS UNIQUE;

CREATE CONSTRAINT IF NOT EXISTS
FOR (c:Cert) REQUIRE c.sha256 IS UNIQUE;

CREATE CONSTRAINT IF NOT EXISTS
FOR (o:Org) REQUIRE o.name IS UNIQUE;

// TXT records identified by (value, kind)
CREATE CONSTRAINT IF NOT EXISTS
FOR (t:TXT) REQUIRE (t.value, t.kind) IS UNIQUE;

// Autonomous System Number
CREATE CONSTRAINT IF NOT EXISTS
FOR (a:ASN) REQUIRE a.number IS UNIQUE;

// Hosting/CDN provider names
CREATE CONSTRAINT IF NOT EXISTS
FOR (p:Provider) REQUIRE p.name IS UNIQUE;

// ---------- Helpful property indexes ----------
CREATE INDEX IF NOT EXISTS
FOR (d:Domain) ON (d.componentId);

CREATE INDEX IF NOT EXISTS
FOR (d:Domain) ON (d.zone);          // optional, if you set zone like ".vcu.edu"
CREATE INDEX IF NOT EXISTS
FOR (c:Cert)   ON (c.not_before);
CREATE INDEX IF NOT EXISTS
FOR (c:Cert)   ON (c.not_after);

// ---------- Relationship property indexes (Neo4j 5+) ----------
CREATE INDEX IF NOT EXISTS
FOR ()-[r:RESOLVES_TO]-() ON (r.created_at);

CREATE INDEX IF NOT EXISTS
FOR ()-[r:HAS_CERT]-() ON (r.not_before);

CREATE INDEX IF NOT EXISTS
FOR ()-[r:HAS_CERT]-() ON (r.not_after);