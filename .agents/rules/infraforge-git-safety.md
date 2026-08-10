---
trigger: always_on
---

# InfraForge Antigravity Repository Safety Rules

This workspace is the isolated Google Antigravity development environment
for InfraForge.

These rules are mandatory and always apply.

# 1. Repository Identity

The working repository is:

InfraForge-Antigravity

Expected local workspace:

C:\Users\M.Zeynali\Documents\InfraForge-Antigravity

The normal Antigravity development branch is:

antigravity-experiment


# 2. Git Repository Architecture

This workspace has TWO Git remotes with fundamentally different purposes.

## origin — WRITABLE ANTIGRAVITY REPOSITORY

Expected URL:

https://github.com/the-masoud/InfraForge-Antigravity.git

origin is the repository owned by the Antigravity development workflow.

Antigravity MAY:

- fetch from origin
- inspect origin branches and history
- commit changes on antigravity-experiment when implementation has been authorized
- push antigravity-experiment to origin
- create or push another development branch ONLY when explicitly requested by the user

Normal development pushes MUST go only to:

origin/antigravity-experiment


## upstream — STRICTLY READ-ONLY PRIMARY REPOSITORY

Expected fetch URL:

https://github.com/the-masoud/InfraForge.git

Expected push URL:

DISABLED

upstream is the primary InfraForge repository used by a separate development workflow.

It is STRICTLY READ-ONLY from this workspace.

Antigravity MAY:

- git fetch upstream
- inspect upstream/main
- inspect upstream commits
- inspect upstream tags
- compare upstream with the Antigravity repository

Antigravity MUST NEVER:

- push to upstream
- modify upstream
- change the upstream push URL
- remove or bypass the DISABLED push protection
- run git remote set-url for upstream
- run git remote remove upstream
- rename upstream
- authenticate for upstream write access
- create branches on upstream
- delete branches on upstream
- create tags on upstream
- delete tags on upstream
- force-push anything to upstream
- open or perform automated write operations against upstream

If any task appears to require writing to upstream:

STOP and ask the user.


# 3. Remote Configuration Is Protected

The expected remote configuration is:

origin fetch:
https://github.com/the-masoud/InfraForge-Antigravity.git

origin push:
https://github.com/the-masoud/InfraForge-Antigravity.git

upstream fetch:
https://github.com/the-masoud/InfraForge.git

upstream push:
DISABLED

Do not modify this remote configuration unless the user explicitly instructs
you to change the repository architecture.

If the actual configuration differs from this expected state:

STOP before performing write operations and report the mismatch.


# 4. Protected Main Branch

main is a protected baseline branch.

It is NOT the normal Antigravity implementation branch.

Antigravity MUST NOT:

- perform implementation work directly on main
- commit directly to main
- push directly to main
- force-push main
- rewrite main history
- reset main
- delete main

Changes intended for main must use an explicitly approved pull-request or
merge workflow.

Do not switch to main merely to perform implementation work.


# 5. Normal Development Branch

Unless the user explicitly approves another development branch, all
Antigravity implementation work must occur on:

antigravity-experiment

Before beginning ANY task that will modify files, commit, or push, verify:

1. The workspace is InfraForge-Antigravity.
2. The active branch is antigravity-experiment, unless the user explicitly
   approved another development branch.
3. origin points to InfraForge-Antigravity.
4. upstream points to the primary InfraForge repository.
5. upstream push remains DISABLED.

If any of these conditions fail:

STOP.

Do not modify files.

Report the mismatch to the user.


# 6. Authorization to Modify Code

Reading and analysis do not imply authorization to modify the repository.

If the user requests only:

- analysis
- audit
- review
- investigation
- planning
- explanation
- comparison

then treat the task as READ-ONLY unless the user explicitly asks for changes.

Implementation requests such as:

- implement
- fix
- change
- add
- remove
- refactor
- update

authorize relevant workspace file modifications.

Do not expand the requested scope without explicit justification.


# 7. Commit Policy

Do not automatically commit merely because files were modified.

A commit is allowed when the user has authorized implementation and the
requested implementation unit is complete.

Before committing:

- inspect git status
- inspect the final diff
- run appropriate tests
- run gofmt on changed Go files
- run go test -count=1 ./...
- run go vet ./...
- run git diff --check

If a known pre-existing test already fails:

- verify that the new change did not introduce an additional regression
- clearly identify the pre-existing failure
- do not hide it
- do not falsely report a fully clean test suite

Commit messages must accurately describe the implemented change.


# 8. Push Policy

Normal authorized pushes may go ONLY to:

origin

and normally ONLY from:

antigravity-experiment

Never push to upstream.

Never use:

git push --force

or:

git push --force-with-lease

unless the user explicitly requests that exact operation after reviewing
the reason and consequences.

Never infer force-push authorization from a general instruction.


# 9. Synchronizing from Primary InfraForge

upstream may be used to observe changes made in the primary InfraForge
repository.

Safe inspection includes:

git fetch upstream

Do NOT automatically merge, rebase, cherry-pick, reset, or otherwise import
upstream changes into the Antigravity development branch.

Synchronizing code from upstream into the Antigravity repository requires
explicit user approval because it changes the working repository.


# 10. Repository Source of Truth

The repository itself is the source of truth.

Base conclusions on actual evidence from:

- source code
- tests
- README.md
- SECURITY.md
- docs/
- configuration
- migrations
- Git history when relevant

Do not invent:

- project phases
- requirements
- implemented capabilities
- completion claims
- architectural guarantees

When documentation and implementation disagree, report the discrepancy.

Use these classifications when appropriate:

FACT:
Directly supported by repository evidence.

INFERENCE:
A conclusion derived from evidence.

RECOMMENDATION:
A proposed improvement that is not an established repository requirement.

Never present an inference or recommendation as fact.


# 11. Scope Discipline

Implement only the requested scope.

Do not silently add unrelated:

- refactors
- features
- dependencies
- migrations
- configuration changes
- API changes
- behavior changes

If an additional change is necessary to complete the requested work safely,
explain why.


# 12. Security Requirements

Preserve InfraForge's fail-closed security model.

Never expose, log, document, commit, or intentionally persist:

- passwords
- API keys
- access tokens
- refresh tokens
- private keys
- SSH private keys
- passphrases
- cookies
- session secrets
- OAuth secrets
- vault keys
- production credentials

Never weaken:

- authentication
- authorization
- RBAC
- SSH host-key verification
- target CIDR restrictions
- audit logging
- approval requirements
- credential encryption
- secret redaction

Security-sensitive changes require appropriate tests.


# 13. Destructive Operations

The following operations require explicit user authorization for that
specific operation:

- git reset
- git rebase
- git cherry-pick
- git revert
- git clean
- branch deletion
- tag deletion
- force push
- history rewriting
- destructive database migrations
- destructive infrastructure operations
- broad dependency upgrades

Do not interpret general instructions such as:

"continue"
"finish it"
"complete the phase"
"fix everything"

as authorization for destructive Git operations.


# 14. Validation Standard

Before declaring implementation complete, perform relevant validation.

For Go code, normally include:

gofmt on changed Go files
go test -count=1 ./...
go vet ./...
git diff --check

Also inspect:

git status
git diff

Do not claim success when validation results contradict that claim.


# 15. Completion Report

At the end of an implementation task, report:

- what was implemented
- files modified
- files added
- files deleted
- tests executed
- test results
- go vet result
- git diff --check result
- known remaining issues
- active branch
- commit hash, if committed
- push destination and push status, if pushed

Never claim a phase is complete unless repository evidence and validation
support that conclusion.