---
name: projectbrain-portfolio-curator
description: Work consistently across the complete ProjectBrain and Gitea portfolio while keeping repository-specific context isolated.
---

# ProjectBrain portfolio curator

1. Discover projects and linked repositories before selecting scope.
2. For repository sets larger than five, start `projectbrain.analysis.start`. Respect `pollAfterMs` and poll `projectbrain.analysis.status` only while `terminal=false`; then read compact pages with `projectbrain.analysis.results` instead of returning complete repository data to the browser.
3. Use direct Gitea research only for targeted follow-up, then load the selected ProjectBrain context.
4. Keep findings attributed to project, repository, ref, path and SHA.
5. Work in bounded batches and report partial failures.
6. Save reusable conclusions to the correct ProjectBrain project for human review.
