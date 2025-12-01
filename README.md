
# OSINT Lead Generator & Network Mapper

This repository contains a small, *safe* OSINT pipeline that ingests public indicators (e.g., Certificate Transparency via crt.sh and DNS),
normalizes them, loads them into Neo4j, and visualizes relationships. It also includes a quick analysis step to compute centrality.

## Quickstart (Option A: Docker + Neo4j 5.x)

1) Ensure **Docker** is installed.
2) In a terminal, from this folder, run:

```bash
docker compose up -d
```

This starts Neo4j with APOC & GDS enabled on:
- Browser: http://localhost:7474
- Bolt: bolt://localhost:7687
- Default auth: neo4j / password  (change in `docker-compose.yml`)

## Quickstart (Option B: Neo4j Desktop)

- Create a local DBMS (v5.x), enable **APOC** and **Graph Data Science** plugins, and start it.
- Note the Bolt URL, user, and password.

## Python Setup

```bash
# create venv
python -m venv .venv
# activate
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then edit .env
```

Edit `.env` with your Neo4j settings and (optional) API keys.

## Create Graph Schema

From the project root:
```bash
python -c "from src.loaders.neo4j_loader import Neo4jLoader; import os; from dotenv import load_dotenv; load_dotenv(); neo=Neo4jLoader(os.getenv('NEO4J_URI'), os.getenv('NEO4J_USER'), os.getenv('NEO4J_PASSWORD')); neo.ensure_schema('cypher/00_schema.cypher'); neo.close()"
```

## Run ETL

1) Put a few seed domains into `samples/seeds.txt` (some examples already included).
2) Run:
```bash
python src/etl.py
```

## Verify in Neo4j

Open Neo4j Browser and run:
```cypher
MATCH (n) RETURN labels(n)[0] AS label, count(*) AS c ORDER BY c DESC;
MATCH (d:Domain)-[r:HAS_CERT]->(c:Cert) RETURN d,c LIMIT 25;
```

## Compute Betweenness Centrality (GDS)

Run in the Browser:
```cypher
CALL gds.graph.project(
  'osint',
  ['Domain','Email','Handle','IP','Cert'],
  {RESOLVES_TO:{type:'RESOLVES_TO',orientation:'UNDIRECTED'},
   HAS_CERT:{type:'HAS_CERT',orientation:'UNDIRECTED'},
   MENTIONS:{type:'MENTIONS',orientation:'UNDIRECTED'},
   USES_DOMAIN:{type:'USES_DOMAIN',orientation:'UNDIRECTED'}}
);

CALL gds.betweenness.stream('osint') YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS n, score
SET n.centrality = score
RETURN labels(n)[0] AS label, coalesce(n.fqdn, n.address, n.name, n.addr, n.sha256) AS id, score
ORDER BY score DESC LIMIT 20;
```

## Bloom

Create a Bloom perspective, color by label, and size by `centrality`.

## Notes

- Sources are **public and ToS-compliant**. Respect rate limits (crt.sh is free but not guaranteed).
- This repo is an educational MVP; extend with Common Crawl/news parsing and richer provenance later.
