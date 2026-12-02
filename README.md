# Orion Gate

**An open-source SQL firewall for AI agents.**

Give AI agents controlled access to PostgreSQL, MySQL, and BigQuery through MCP or REST.

Orion Gate enforces schema access, tenant isolation, read-only query policies, and sensitive-data masking at the gateway. Policy evaluation is deterministic and runs without an additional LLM call.

Orion Gate is Apache 2.0 software that you run in your own infrastructure. A Cloud account is optional. Orion Cloud is a separate, closed-source hosted service.

[![Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/orion-gate)](https://pypi.org/project/orion-gate/)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![MCP](https://img.shields.io/badge/MCP-supported-green)

[Website](https://orion-web--mkulima-d5242.us-central1.hosted.app/) · [Documentation](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/) · [Quickstart](#quickstart) · [Try Orion Cloud](https://orion-web--mkulima-d5242.us-central1.hosted.app/signup/)

## Start here

- **Run Gate yourself** — follow the [offline quickstart](#quickstart), then [connect your database and agent](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#rest-api) over REST or MCP. No Cloud account is required.
- **Use the hosted service** — [create an Orion Cloud account](https://orion-web--mkulima-d5242.us-central1.hosted.app/signup/) and follow the [hosted setup guide](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/?release=4a8b8dc#hosted-quickstart). Cloud manages the gateway and connects to your database.
- **Explore before integrating** — try the [interactive attack simulator](https://orion-web--mkulima-d5242.us-central1.hosted.app/) or [agent playground](https://orion-web--mkulima-d5242.us-central1.hosted.app/playground/). These demos let you explore behavior before connecting your own database.

## Architecture

![Orion Gate architecture: tenant-scoped AI agents pass through five enforcement layers to SQL data sources, with optional cloud telemetry.](docs/assets/orion-gate-architecture.svg)

Orion Gate sits between your AI agents and your databases, enforcing
policy before queries execute and before results reach the model.

## What Gate enforces

| Layer | Enforcement |
| --- | --- |
| Schema projection | Exposes only permitted tables and columns to agents. |
| SQL AST firewall | Applies tenant filters, validates query structure, and rejects disallowed operations. |
| Differencing guard | Checks for patterns that can disclose information across aggregate queries. |
| Read-only execution | Enforces query timeouts, resource limits, and row caps. |
| Result policy | Masks configured fields, redacts recognized secrets and personal data, and can suppress small groups. |

For a standalone gateway, configure policy in `orion.yaml`.

## Quickstart

Try Orion Gate locally without a database, API key, or Cloud account.

Requires Python 3.11+ and [pipx](https://pipx.pypa.io/).

```sh
pipx install 'orion-gate[postgres]'

curl -fsSL https://raw.githubusercontent.com/Osen761/orion-gate/main/orion.example.yaml -o orion.yaml

orion-gate validate --config orion.yaml

orion-gate check-sql --config orion.yaml \
  --tenant org_acme \
  --sql 'SELECT id, amount FROM orders'
```

Orion Gate validates the query and applies the tenant policy:

```sql
SELECT id, amount
FROM orders
WHERE orders.org_id = 'org_acme'
LIMIT 100
```

The command returns the policy decision and rewritten SQL without
connecting to a database.

## Connect your agent

Connect over MCP or call the REST API directly.

| Interface | Endpoint |
| --- | --- |
| MCP (Streamable HTTP) | `POST /mcp` |
| Schema discovery | `GET /v1/schema` |
| Governed SQL | `POST /v1/query` |

Connect Claude Desktop, Cursor, LangGraph, OpenAI Agents SDK,
or your own agent through MCP or REST.

See the [database and agent setup guide](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#rest-api)
for configuring a database connection and tenant-scoped agent credentials.

## Performance

A local reference benchmark measured **4.77 ms median** and **12.43 ms p99** across 3,000 AST policy validation runs on an Intel Core i5-4310U at 2.00 GHz with Python 3.12.3. These timings cover policy validation and rewriting and exclude network latency, database execution, and result masking. [Benchmark methodology](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#verification)

## Security model

Orion Gate is an application-layer security boundary designed to
complement native database access controls.

For production deployments:

- Use read-only database credentials.
- Use native row-level security where supported and connect with a role subject to it.
- Issue short-lived, tenant-scoped agent tokens.
- Review allowed tables, columns, and database views.

Gateway enforcement has limitations, including database dialect
differences and statistical inference risks.

Database controls govern what the database role can access. Gate adds controls on what an agent can discover, query, and receive through the gateway. [How Gate fits with database access controls, including PostgreSQL RLS](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#database-access-controls)

Review the [security policy](SECURITY.md) and [architecture](ARCHITECTURE.md) before deploying.

## Orion Gate and Orion Cloud

| Deployment | Where queries run | What Cloud adds |
| --- | --- | --- |
| **Standalone Gate** | Your self-hosted gateway | No Cloud service required |
| **Hybrid Gate + Cloud** | Your self-hosted gateway | Centralized policies, fleet management, and audit history |
| **Hosted Cloud gateway** | Orion Cloud connects to your database and processes query results | Managed gateway and centralized administration |

[Open Orion Cloud](https://orion-web--mkulima-d5242.us-central1.hosted.app/) · [Create an account](https://orion-web--mkulima-d5242.us-central1.hosted.app/signup/) · [Sign in](https://orion-web--mkulima-d5242.us-central1.hosted.app/login/) · [Hosted setup guide](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/?release=4a8b8dc#hosted-quickstart)

Orion Cloud’s application and console are closed-source. This repository contains the independently usable Apache 2.0 Gate.

In hybrid mode, database credentials and raw query results stay in your infrastructure. Gate can send redacted audit metadata to Cloud and pull published policies when those features are enabled. [Orion Cloud deployment guide](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#orion-cloud)

## Documentation

- [Architecture](ARCHITECTURE.md)
- [Install, configure, and connect an agent](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#quickstart) · [Repository setup guide](GETTING_STARTED.md)
- [Example policy](orion.example.yaml)
- [Security policy](SECURITY.md)
- [Docker deployment](Dockerfile.gate)
- [Roadmap](ROADMAP.md)

## Contributing

For ordinary bugs, feature requests, and documentation improvements, [open a GitHub issue](https://github.com/Osen761/orion-gate/issues). Report vulnerabilities privately using the [security disclosure process](SECURITY.md#reporting-a-vulnerability).

## License

Apache License 2.0. See [LICENSE](LICENSE).

<!-- mcp-name: io.github.Osen761/orion-gate -->
