# Repository engineer tool contract

Use `chatgpt/*` or `codex/*` change branches only. File updates, deletes, moves and patches require the current file SHA. PR updates require the current PR head SHA.

`gitea.pullrequest.merge` is available only when all connector-enforced checks pass:

- the PR is open, non-draft and mergeable;
- its head is a safe change branch and matches `expectedHeadSha`;
- its base is the repository default branch;
- a completed successful canonical full `pull_request` validation and required status exist for that exact SHA;
- required reviews and approvals pass; the protected base is current.

`gitea.branch.delete` accepts only a safe change branch from a merged PR and requires its exact current head SHA. Force push, arbitrary commands, repository deletion, default-branch mutation and repository administration remain unavailable.

`gitea.workspace.run` is not arbitrary execution. It selects one of six fixed
profiles in the repository-owned managed validation workflow. Durable workspace
state is reconstructed from the branch, PR and Actions history rather than chat
memory or connector-local storage.
