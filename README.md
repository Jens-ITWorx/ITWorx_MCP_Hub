# ITWorx MCP Hub

**A self-hosted control plane for governing which MCP clients can discover and use tools.**

ITWorx MCP Hub connects clients to approved tools and knowledge. It scopes access by project, environment and client identity, and records the policy decision and audit context for each governed call.

![ITWorx MCP Hub overview showing the governed request path, service health and actions that need review](apps/web/docs/demo/overview.webp)

## See the Hub in action

The overview shows the request path from a client through the policy gate and gateway to approved connectors. Open the **Catalog** to inspect tool scope, readiness and risk. Use **Operations** to review connector checks, catalog drift, backup freshness and recent calls.

<details>
<summary>Catalog</summary>

[![Tool catalog with project and environment filters, readiness and risk labels](apps/web/docs/demo/catalog.webp)](apps/web/docs/demo/catalog.webp)

</details>

<details>
<summary>Operations</summary>

[![Operations view with reconciliation, backup status and call trends](apps/web/docs/demo/operations.webp)](apps/web/docs/demo/operations.webp)

</details>

These screenshots show the v1.0.0 interface from revision `094837bc`, running in an isolated browser test with a test identity provider, a disposable local database and simulated connector responses. Statuses and counts describe the fixture. The [mobile overview](apps/web/docs/demo/mobile.webp) uses the same workspace at 390 pixels wide.

To reproduce the captures, build the web application and run the visual checks with capture enabled. The harness starts its own loopback services.

```bash
pnpm --filter @itworx-mcp-hub/web build
cd apps/web
SOL_VISUAL_REVIEW=1 pnpm exec playwright test visual-quality.spec.ts
```

## What it provides

- A management UI for projects, readiness, policies, connector health and audit history.
- An MCP dataplane and router with authenticated, bounded tool discovery and invocation.
- Target-specific integrations for knowledge, Gitea, ProjectBrain, AppOps and infrastructure.
- OIDC client onboarding and separately scoped service-to-service credentials.
- Explicit deny-by-default authorization inside sensitive connectors.
- PostgreSQL persistence, migrations, workers and recovery tooling.

The gateway, API and normal connectors never receive a Docker socket. Only the dedicated read broker may access it, through its purpose-built read-only interface. There is no general shell, unrestricted SQL or arbitrary filesystem tool.

## Architecture

```mermaid
flowchart LR
  Client[MCP client] --> Router[Authenticated dataplane]
  UI[Management UI] --> API[Control API]
  API --> DB[(PostgreSQL)]
  Router --> Policy[Scoped connector authorization]
  Policy --> Tools[Approved tools and knowledge]
```

`apps/web` contains the React management UI; `services` contains runtime services; `connectors` supplies integrations; `packages` holds shared policy/contracts. Compose definitions, image build contexts and database migrations live in `infrastructure`.

## Repository layout

| Path | Contents |
| --- | --- |
| `apps/web` | React and TypeScript management UI |
| `services` | Control API, worker, dataplane router, Docker read broker and shared runtime |
| `connectors` | Knowledge, Gitea, Unraid, MobilityOps and ROMbuilder connectors |
| `packages` | Shared contracts, policy engine, connector kit and runtime helpers |
| `contracts` | JSON Schemas for projects, connectors, tools and policies |
| `catalog` | Declarative projects, policies, capability packs and tool manifests |
| `infrastructure` | Compose stack, image build contexts, database migrations and secret layout |
| `plugins` | Client plugin with skills for the Gitea and ProjectBrain tools |
| `scripts` | Verification, release, backup and operator tooling |
| `tests` | Python unit, contract, migration and end-to-end tests |
| `docs` | Security and MCP documentation |

## Getting started

Development uses Python 3.13 with [uv](https://docs.astral.sh/uv/), Node.js 24 and pnpm 10.33.

```bash
uv sync --locked
pnpm install --frozen-lockfile
python scripts/verify.py
```

`scripts/verify.py` is the single quality gate. It validates the catalog, schemas and source manifest, then runs formatting, linting, type checks, import-boundary checks, the Python test suite and the frontend typecheck, lint, tests and build. Browser and integration tests that need external services are skipped unless those services are configured.

The source manifest (`PACK_MANIFEST.json`) is not committed: `scripts/export_release.py` generates it for the exported commit and verifies the archive against it.

## Deployment

Container deployment requires Docker with Compose, your own images and external services. The stack is configuration-driven; there is no one-command public demo.

1. Copy `infrastructure/compose/.env.example` to an untracked `.env` in that directory.
2. Replace every `REPLACE_*` value: host paths, bind addresses, OIDC issuer and client settings, project and resource bindings and immutable image references.
3. Build the images from the supplied contexts and pin them by digest. Create the secret files outside Git as described in [Secret storage](infrastructure/secrets/README.md).
4. Review the [Compose requirements](infrastructure/compose/COMPOSE_REQUIREMENTS.md), configure TLS routing and run the database migrations before starting the stack.
5. Check authentication, connector reachability and denied operations before onboarding clients.

```bash
cd infrastructure/compose
docker compose --env-file .env config --quiet
# Start only after required inputs, secret files and image references are reviewed.
docker compose --env-file .env up -d
```

The catalog in this repository describes the maintainer's own projects. Replace those project, workspace and resource bindings with your own before catalog reconciliation. OIDC, registries and connector targets are operator-supplied; optional connectors can stay unconfigured. The development override in `docker-compose.dev.yml` is an engineering environment, not an internet-ready deployment.

## Onboard one client before expanding access

1. Register one project, environment and client identity with explicit resource bindings.
2. Configure only the connector that use case needs and check its readiness.
3. Discover the client's permitted tools and invoke one bounded read operation.
4. Check the matching policy decision and audit entry.
5. Confirm that an out-of-scope request is denied before granting more.

Tool discovery, connector reachability and authorization are separate checks. An empty tool list can mean missing bindings or a denied scope; it is not a reason to grant global access. Back up the database, the external secret files and the deployment configuration together.

See [Client onboarding](docs/04-mcp/CLIENT_ONBOARDING.md) and the [Security invariants](docs/02-security/SECURITY_INVARIANTS.md). A visible tool is not permission to use it: project, environment, resource identity and caller privileges are checked independently.

## Documentation

The [MCP documentation](docs/04-mcp/) covers client onboarding, tool contracts and protocol behaviour; the [security documentation](docs/02-security/) covers the threat model, invariants and secret handling.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

See [LICENSE.md](LICENSE.md). Third-party dependencies keep their own licenses.
