# DevRunbook MCP

The Hub exposes DevRunbook (`https://devrunbook.example.com/api/mcp`) on the
existing project route `https://mcp.example.com/mcp/devrunbook/prod`, next to
the DevRunbook knowledge and Gitea tools. DevRunbook is a guidance service
(DevRunbook D-061): Codex, Claude Code and Hermes ask `devrunbook.guidance.get`
how to approach a task ("bugfix in spoortrack") and get one package back, the
composed prompt, related playbooks with reasons, workspace standards and
project facts. They do the work themselves and report with
`devrunbook.guidance.feedback.record` whether it helped. DevRunbook starts and
tracks no work; its former run tools are gone. Asking is optional (DevRunbook
D-062): agents work normally without DevRunbook, treat "no matching advice"
and any failure as "carry on", and give their own instruction files and the
user precedence over the advice. The guidance call is limited to 15 seconds.

| Public name | DevRunbook tool | Class |
| --- | --- | --- |
| `devrunbook.playbook.search` | `search_playbooks` | R1 read |
| `devrunbook.playbook.get` | `get_playbook` | R1 read |
| `devrunbook.project.list` | `list_projects` | R1 read |
| `devrunbook.project.get` | `get_project` | R1 read |
| `devrunbook.prompt.preview` | `preview_prompt` | R1 read |
| `devrunbook.guidance.get` | `get_guidance` | R1 read (logs the retrieval) |
| `devrunbook.guidance.feedback.record` | `record_guidance_feedback` | R2 write |
| `devrunbook.project.standards.propose` | `propose_project_standards` | R2 write |
| `devrunbook.workspace.standards.get` | `get_workspace_standards` | R1 read |
| `devrunbook.workspace.standards.propose` | `propose_workspace_standards` | R2 write |

Guidance and prompt preview accept an optional `targetAgent` (`any`,
`codex`, `claude-code` or `hermes`) and `detail` (`short`, `compact` or
`full`); guidance also takes `includeWorkspaceStandards`. The
connector forwards them unchanged; omitting them keeps DevRunbook's defaults.

Workspace standards reads include the confirmed rules and any open proposal.
Proposing standards replaces the complete open proposal, not the confirmed
rules: a workspace owner must review and confirm it in DevRunbook Settings
before it affects generated prompts. Project standards work the same way
(DevRunbook D-062): a proposal changes nothing until a workspace owner accepts
it on the DevRunbook project page. This connector exposes no confirmation
tool.

DevRunbook's own `search` and `fetch` (for ChatGPT deep research) are not
published here: those bare names belong to the Gitea research tools in the
Hub's shared tool namespace. Connect DevRunbook directly when deep research
needs them.

## Security

- The connector authenticates to DevRunbook with one workspace API token
  (`drb_…`), read only from the Docker secret `devrunbook_hub_token`. It is
  never accepted from or returned to the MCP caller; a rejected token answers
  `DEVRUNBOOK_CREDENTIAL_REJECTED` instead of DevRunbook's response.
- DevRunbook scopes every call to that token's workspace and role, and audits
  writes with the token id. The connector forwards the verified Hub client id
  and trace id as provenance (`x-itworx-client-id`, `x-itworx-trace-id`);
  DevRunbook never treats them as authority.
- Reads pass the global read policy. The three writes (guidance feedback,
  project standards, workspace standards proposal) are allowed only by
  `044-devrunbook-governed-run-records` (project `devrunbook`, production,
  enabled client, binding present, at most 64 KiB of arguments). None of them
  deletes data; retrievals and feedback are append-only in DevRunbook.
- Discovery republishes DevRunbook's own input schema, closed with
  `additionalProperties: false` and capped at 16 KiB per tool; any tool not in
  the table above is dropped, and an unknown name is refused on invocation.
- The endpoint is pinned to `https://devrunbook.example.com/api/mcp`, or to
  `http://<ip>:<port>/api/mcp` on a private Docker bridge (172.16.0.0/12) and
  nothing else. The connector does not follow other addresses. When DevRunbook's
  proxy refuses containers, point `DEVRUNBOOK_ENDPOINT` at the port that
  DevRunbook publishes on a Docker bridge gateway of the same host.

## Production activation

1. In DevRunbook, sign in as a workspace owner or editor, open Account → API
   tokens and create a token with scope `write`, named for the Hub. Store it
   as `${SECRETS_DIR}/devrunbook_hub_token`, mode `0600`, owned by the
   deployment `PUID:PGID`, without a trailing newline.
2. Keep `DEVRUNBOOK_HUB_PROJECTS=devrunbook` (the default) and set
   `DEVRUNBOOK_ENDPOINT` as described under Security.
3. Start `connector-devrunbook` first and then the rest of the stack: the
   worker registers every connector gateway and is unhealthy while one is
   unreachable.
4. Verify `tools/list` on the project route, a `devrunbook.guidance.get`
   call, a `devrunbook.guidance.feedback.record` for the returned
   `retrievalId`, and that a call from another project is refused.
   Revoke the token in DevRunbook to cut the Hub off at once.
