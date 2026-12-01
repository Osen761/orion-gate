# Connect Orion Gate to a database and an agent

Start with the [offline quickstart](README.md#quickstart) to install Gate and get the sample policy. This guide uses PostgreSQL and port 8080. For MySQL or BigQuery, install the matching driver extra and update the dialect and connection settings.

## Configure and run Gate

1. Edit `orion.yaml` to match your allowed tables and columns. Map each tenant-scoped table to its tenant column under `policy.tenant_isolation.tables`. Configure sensitive-field masks, row limits, and timeouts.
2. Set `DATABASE_URL` to a connection string for a read-only role. Set `ORION_JWT_SECRET` to a securely stored signing secret of at least 32 random bytes.
3. Validate the policy and start Gate.

```sh
orion-gate validate --config orion.yaml
orion-gate serve --config orion.yaml --port 8080
```

In a second terminal with the same signing secret, mint a short-lived token. Replace `org_acme` with the agent’s tenant.

```sh
orion-gate mint-token --config orion.yaml --sub example-agent --tenant org_acme --ttl 900
```

Give the client the issued token. Keep the signing secret and database credentials on the server.

## Connect with MCP

For clients that use an `mcpServers` configuration, use the Streamable HTTP endpoint:

```json
{
  "mcpServers": {
    "orion-gate": {
      "type": "streamable-http",
      "url": "http://localhost:8080/mcp",
      "headers": {
        "Authorization": "Bearer <AGENT_JWT>"
      }
    }
  }
}
```

Use `list_allowed_tables` and `describe_table_schema` to discover the approved schema. Send queries with `query_governed_sql`.

## Connect with REST

Set `AGENT_JWT` to the issued token and request the tenant’s projected schema.

```sh
curl -fsS http://localhost:8080/v1/schema -H "Authorization: Bearer ${AGENT_JWT}"
```

Send a JSON body with a `sql` field to `POST /v1/query`. Set `dry_run` to `true` to inspect a policy decision without executing the submitted query.

Review the [security policy](SECURITY.md) before production deployment. See the [Orion Cloud guide](https://orion-web--mkulima-d5242.us-central1.hosted.app/docs/#orion-cloud) for centralized policy management.
