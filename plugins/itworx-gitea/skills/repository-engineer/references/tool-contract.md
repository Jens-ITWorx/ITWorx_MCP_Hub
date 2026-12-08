# Repository engineer tool contract

Use `chatgpt/*` or `codex/*` change branches only. File updates, deletes, moves and patches require the current file SHA. PR updates require the current PR head SHA.

`gitea.pullrequest.merge` is available only when all connector-enforced checks pass:

- the PR is open, non-draft and mergeable;
- its head is a safe change branch and matches `expectedHeadSha`;
- its base is the repository default branch;
- the administrator-managed validation policy matches the exact repository identity and default branch; absent policy retains `ci_v1`;
- `ci_v1` requires a completed successful canonical full `pull_request` validation and required status for that exact SHA;
- explicit `protected_source` requires a locked exact default branch and disabled CI-status requirements; no Actions run is claimed or required;
- required reviews and approvals pass; the protected base is current.

`gitea.branch.delete` accepts only a safe change branch from a merged PR and requires its exact current head SHA. Force push, arbitrary commands, repository deletion, default-branch mutation and repository administration remain unavailable.

For `protected_source`, `gitea.change.status` reports `validationState=not-required`
and the actual merge blockers. CI dispatch, PR-validation retriggering and
canonical CI-governance writes return `GITEA_CI_RETIRED`. Do not infer this mode
from missing statuses, request caller-controlled policy overrides or equate a
successful merge with deployment acceptance.

Under `ci_v1`, `gitea.workspace.run` selects one of six fixed
profiles in the repository-owned managed validation workflow. Durable workspace
state is reconstructed from the branch, PR and Actions history rather than chat
memory or connector-local storage.
