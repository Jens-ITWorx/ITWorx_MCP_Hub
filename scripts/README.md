# Scripts

Repository tooling. The verification and manifest scripts use only the Python standard library, so they run before the project toolchain is installed.

## Verification and source manifest

```bash
python scripts/verify.py           # the single quality gate
python scripts/validate_pack.py --require-manifest
python scripts/create_manifest.py  # refresh PACK_MANIFEST.json after changing tracked files
python scripts/security_scan.py --output <path>
python scripts/compose_release_check.py --compose infrastructure/compose/docker-compose.yml
```

`validate_pack.py` checks catalog identities and cross-references, contract JSON syntax, forbidden generic tool patterns, obvious secrets and the checksum manifest. `PACK_MANIFEST.json` records the size and SHA-256 of every tracked file as `git archive` produces it, so a Windows and a Linux checkout of the same commit validate identically.

## Production preflight and deployment

`promotion_preflight.py` is a read-only, fail-closed production gate. It checks
operator-supplied paths, secret-file mode/ownership, immutable Compose image
references, Docker networks, DNS expectations, and TCP reachability without
printing secret values. It must be run with an external production env file;
the repository `.env.example` is intentionally not sufficient.

`tower_deploy.py` deploys Hub services straight to the Unraid host over SSH (set `TOWER_HOST` first) (plan, build,
Trivy scan, backup, rollout with automatic rollback). It refuses to deploy
`connector-gitea` with an empty merge-policy list while the live one has rows,
and `refresh-merge-policies --yes` recomputes that list from the AppOps
controller. See
`docs/09-release/TOWER_DIRECT_DEPLOY.md`.

`verify_demo_token_runtime.py` is a second, live-Docker read-only gate for the
Fleet Ops demo token. Run it on Tower immediately before minting or revoking:

```sh
python scripts/verify_demo_token_runtime.py \
  --router-container itworx-mcp-hub-dataplane-router-1 \
  --expected-host-file /srv/example/appdata/itworx-mcp-hub/config/demo-token-revocations.json
```

It rejects a missing env-file value, a repository example fallback, a wrong
mount source, a writable mount, or any file mode other than `0600`.

`verify_demo_token_flow.py` is the live functional proof. It mints a one-hour
demo token in memory, calls the fixed Fleet Ops tool, atomically revokes that
token even when the valid call fails, then requires a `401` for the revoked
call. It prints only HTTP/content metadata, never the token or response body:

```sh
python -m scripts.verify_demo_token_flow \
  --endpoint https://mcp.example.test/mcp/mobilityops/prod \
  --key-file /srv/example/appdata/itworx-mcp-hub/secrets/demo_token_signing_key \
  --revocations-file /srv/example/appdata/itworx-mcp-hub/config/demo-token-revocations.json
```

On Tower, use the optional container profile instead of the host Python
runtime (which is intentionally not a project dependency environment):

```sh
docker compose --env-file /srv/example/appdata/itworx-mcp-hub/config/production.env.pending \
  -f infrastructure/compose/docker-compose.yml \
  -f infrastructure/compose/docker-compose.prod.yml \
  run --rm --no-deps operator-tools \
  --endpoint http://dataplane-router:8080/mcp/mobilityops/prod \
  --key-file /run/secrets/demo_token_signing_key \
  --revocations-file /etc/itworx/demo-token-revocations.json
```

## Codex machine clients

The production Codex path is documented in
`docs/04-mcp/CODEX_INTEGRATION.md`. Its bounded operator tools are:

- `new_codex_credential.ps1`: create a CSPRNG credential in a current-user-only file;
- `authentik_provision_mcp_service_account.py`: idempotent Authentik shell payload;
- `provision_machine_client.py`: activate the exact Authentik subject and project binding;
- `install_codex_mcp.ps1`: install the secret-free Codex stdio configuration;
- `mcp_stdio_bridge.py`: retrieve/refresh M2M tokens and forward only allowlisted MCP methods.
