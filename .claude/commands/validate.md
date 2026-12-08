Run full validation on the repository.

Execute `task validate`, which runs every gate the Taskfile's `validate` target aggregates: lint and typecheck, the kustomize and Helm renders, ApplicationSet schema and render, policy admission, Pod Security, and the derivation gates CLAUDE.md lists. CI runs a few more that have no local target.

If validation fails:
1. Parse the error output to identify the failing file(s) and line number(s)
2. Read the failing file(s) and diagnose the issue
3. Suggest specific fixes with code snippets
4. After the user approves fixes, re-run `task validate` to confirm

If validation passes, report success with a summary of what was checked: each gate that ran, and the counts each one prints for what it examined.
