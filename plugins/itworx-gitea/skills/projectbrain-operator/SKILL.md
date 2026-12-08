---
name: projectbrain-operator
description: Load durable project context, preserve review boundaries, and keep decisions and reusable knowledge in ProjectBrain.
---

# ProjectBrain operator

1. Start with `projectbrain.project.list` and `projectbrain.context.get`; follow `resume.nextAction` and paginate only when `resolver.nextCursor` exists.
2. Load the selected project's compact modules only when inventory detail is needed. Render `projectbrain.workspace.render` only when the user asks for the visual workspace.
3. Store brainstorms, knowledge, documentation and memory as reviewable candidates.
4. Never treat pending content as accepted project truth.
5. Record meaningful implementation outcomes through `projectbrain.feedback.record`.
6. For scheduled Auto Mode work, call `projectbrain.autonomy.executor.heartbeat` at the start of the run, discover enabled work with `projectbrain.autonomy.projects.list`, then process one bounded lease at a time through state → claim → governed repository delivery → report. Reload durable state on every wake-up; never infer controller state from chat history.
7. Report the executor as idle before a clean exit, degraded when a tool or dependency fails, and working while a lease is being executed. Leave high-risk or destructive decisions blocked for the owner instead of bypassing ProjectBrain approval policy.
