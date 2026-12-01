# Orion Gate Architecture

Orion Gate is a standalone, zero-LLM deterministic SQL AST and MCP security firewall (`Apache-2.0`) sitting between AI agents and production PostgreSQL, MySQL, and BigQuery databases.

## 5-Layer Defense Pipeline

```
AI Agent / MCP Client / App Backend
        │
        │  Authorization: Bearer <ORION_LOCAL_TOKEN or scoped HS256 JWT>
        ▼
  1. Schema Projection (`orion_gate/security/schema_projection.py`)
     • Filters schemas through `allowed_tables`, `denied_tables`, `allowed_columns`,
       `denied_columns`, default sensitive column/table lists, and JSON/JSONB blocks.
        │
        ▼
  2. SQL AST Firewall (`orion_gate/security/sql_policy.py`)
     • Parses SQL via `sqlglot` (rejects multi-statements, DDL/DML, `SELECT *`,
       `UNION` leaks, obfuscation functions, nested-quantifier regex, dangerous
       functions like `pg_read_file`/`dblink`, and cross joins).
     • Enforces lexical CTE / subquery / table-alias scoping and injects tenant
       predicates across `WHERE`, CTEs, `UNION` branches, and `LEFT JOIN ... ON`.
     • Clamps row limits deterministically (`LIMIT <= limits.max_rows`).
        │
        ▼
  3. K-Anonymity & Differencing Guard (`orion_gate/security/differencing.py`)
     • Tracks structural query templates (`template_hash` vs `variant_hash`) and
       blocks single-query or multi-query complement / `NULLIF` differencing attacks.
        │
        ▼
  4. Read-Only Connector Execution (`orion_gate/connectors/`)
     • Executes rewritten SQL via pooled PostgreSQL, MySQL, or BigQuery connectors
       with statement timeouts and optional cost / bytes-billed guardrails.
        │
        ▼
  5. Result Policy & PII Scrubbing (`orion_gate/security/result_policy.py`)
     • Enforces `limits.max_rows`, k-anonymity `minimum_group_size` suppression,
       declarative `pii_masking` rules (`redact`, `redact_email`, `mask_phone`,
       `hash`, `last4`), and defense-in-depth scrubbing of secrets, emails, phones,
       SSNs, and Luhn-valid payment card numbers.
```

## Runtime Interfaces

- **CLI (`orion_gate/cli.py` / `orion-gate`):**
  - `orion-gate validate --config orion.yaml`
  - `orion-gate check-sql --config orion.yaml --sql "..." --tenant org_acme`
  - `orion-gate mint-token --config orion.yaml --sub agent-1 --tenant org_acme`
  - `orion-gate serve --config orion.yaml --host 0.0.0.0 --port 8000`
- **REST Firewall (`orion_gate/api/gateway.py`):** `GET /v1/schema`, `POST /v1/query`
- **MCP Streamable HTTP Server (`orion_gate/api/mcp.py`):** `POST /mcp`, `GET /mcp`, `DELETE /mcp` exposing `list_allowed_tables`, `describe_table_schema`, and `query_governed_sql`
- **Interactive Attack Simulator (`orion_gate/api/demo_simulator.py`):** `GET /v1/demo/presets`, `POST /v1/demo/simulate`
- **Optional Control-Plane Telemetry Sync (`orion_gate/security/cloud_sync.py`):** opt-in row-free telemetry & policy-bundle client when `ORION_API_KEY` + `ORION_CLOUD_URL` are configured.

## How policy applies to a request

**Before the query.** Schema projection exposes only the approved tables and columns under the caller’s policy. The same projection defines which fields the SQL validator accepts.

**During validation and execution.** Gate parses the query in the configured database dialect. It resolves table references in their own scopes, applies tenant filters to mapped tables, and clamps the row count. Approved SQL runs with the configured database connection and execution limits.

**Before returning results.** Gate applies configured column masks, checks for common secrets and personal data, and can suppress small groups. See the [security boundaries](SECURITY.md#known-limitations) for what these checks cover.

PostgreSQL row-level security applies inside the database, including to clients that connect directly. Gate applies policy on its HTTP interfaces and adds schema projection and result masking. Use both where possible.

## Verification and performance

The [test suite](tests/) covers SQL policy, schema projection, tenant tokens, result masking, CLI behavior, and API responses. After installing the development extra with `python -m pip install -e '.[dev]'`, run:

```sh
python -m unittest discover -s tests -p 'test_*.py'
```

The [AST benchmark](benchmarks/ast_latency.py) measures validation for simple reads, aggregates with joins, and rejected queries. It excludes transport, database execution, and result masking. One reference run on an Intel Core i5-4310U at 2.00 GHz with Python 3.12.3 measured 4.77 ms median and 12.43 ms p99 across 3,000 measured runs after 60 warmups.

```sh
PYTHONPATH=. python benchmarks/ast_latency.py --iterations 3000 --warmup 60
```
