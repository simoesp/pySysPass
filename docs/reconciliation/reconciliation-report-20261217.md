# Repository Reconciliation Report — 2026-12-17

## Phase A: Discovery Summary

**Repository**: /srv/pySysPass
**Default branch**: main (tracking origin/main)
**Authoritative remote**: origin (https://github.com/simoesp/pySysPass.git)

### Inventory

| Item | Count |
|------|-------|
| Worktrees (registered) | 30 |
| Local branches | 116 |
| Remote-tracking branches | 33 |
| Open PRs | 8 |
| Stashes | 5 (4 with content) |
| Dangling commits (git fsck) | ~40 |
| Uncommitted changes (main worktree) | 8 files |
| Worktrees with local changes | 4 |

### Worktree Overview

| # | Worktree Path | Branch | HEAD (short) | Status | Dirty |
|---|---------------|--------|--------------|--------|-------|
| 1 | /srv/pySysPass | pr111 | 480f6da | **Active** (uncommitted) | YES (8 files) |
| 2 | ~/.hermes/kanban/boards/pysyspass/workspaces/IMPL-017-parity-gate-remediation | fix/impl-017-parity-gate-remediation | 064bb78 | Clean | No |
| 3 | ~/.hermes/kanban/boards/pysyspass/workspaces/IMPL-035/repo | impl-035/coordinated-schema-mutation-lock | d2b9642 | Clean | No |
| 4 | ~/.hermes/kanban/boards/pysyspass/workspaces/IMPL-039 | IMPL-039 | d7641d2 | Clean | No |
| 5 | ~/.hermes/kanban/boards/pysyspass/workspaces/t_85f9f5eb/branch | fix/c7-spa03-token-validation | 8fa3be3 | Clean | No |
| 6 | ~/.hermes/kanban/boards/pysyspass/workspaces/t_85f9f5eb/repo | (detached) | 2df59b1 | Detached | No |
| 7 | ~/.hermes/kanban/boards/pysyspass/workspaces/t_e6eff26f/pySysPass-worktree | (detached) | 77ba66e | Detached | No |
| 8 | /srv/pySysPass/.worktrees/pr95-main-update | pr95-main-update | c6bd6bd | Clean | No |
| 9 | /srv/pySysPass/.worktrees/t_07963b83 | pysyspass/t_07963b83-update-stale-alembic-version-expectation | af9a17e | Clean | No |
| 10 | /srv/pySysPass/.worktrees/t_1e371e0c | pysyspass/t_1e371e0c-fix-pr-107-ruff-lint-errors-n818-excepti | 24df46b | Clean | No |
| 11 | /srv/pySysPass/.worktrees/t_1e7c5e3f | t_1e7c5e3f-pr107-rebase | 63b30f2 | Clean | No |
| 12 | /srv/pySysPass/.worktrees/t_2c271edc | pysyspass/t_2c271edc-add-audit_hmac_key-to-ci-stack-scripts-e | af9a17e | Clean | No |
| 13 | /srv/pySysPass/.worktrees/t_48c9992d | pysyspass/t_48c9992d-qa-pr-112-dependabot-frontend-deps | af9a17e | Clean | No |
| 14 | /srv/pySysPass/.worktrees/t_4a58a6e5 | pysyspass/t_4a58a6e5-impl-044b-implement-gov-002b-provisionin | fbfd090 | **Dirty** | YES (3 files) |
| 15 | /srv/pySysPass/.worktrees/t_4f59619d | pysyspass/t_4f59619d-impl-028-pr-81-fix-backup_crypto.py-perm | 5dc1fbd | Clean | No |
| 16 | /srv/pySysPass/.worktrees/t_53acc7b2 | pr106-work | 4887e33 | Clean | No |
| 17 | /srv/pySysPass/.worktrees/t_5b790645 | dependabot/docker/container-images-7150f45fc0 | 4abbb8f | Clean | No |
| 18 | /srv/pySysPass/.worktrees/t_793be820 | pysyspass/t_793be820-cherry-pick-event_metadata-migration-fix | af9a17e | Clean | No |
| 19 | /srv/pySysPass/.worktrees/t_989fd2d2 | pysyspass/t_989fd2d2-impl-028-pr-81-fix-npm-audit-vulnerabili | 02f4d34 | Clean | No |
| 20 | /srv/pySysPass/.worktrees/t_9ae1cfbb | pysyspass/t_9ae1cfbb-review-pr-112-dependabot-frontend-deps-a | af9a17e | Clean | No |
| 21 | /srv/pySysPass/.worktrees/t_9d422860 | pysyspass/t_9d422860-fix-pytest-regression-on-pr-110-user-id | 4fc61de | Clean | No |
| 22 | /srv/pySysPass/.worktrees/t_b896b5aa | wt/t_b896b5aa | af9a17e | Clean | No |
| 23 | /srv/pySysPass/.worktrees/t_ea681bf8 | pysyspass/t_ea681bf8-fix-pre-existing-ci-failures-on-main-lin | 9356ae4 | Clean | No |
| 24 | /srv/pySysPass/.worktrees/t_eb2971e4 | pysyspass/t_eb2971e4-fix-pr-95-test-failures-backup_crypto-ex | 0882ad4 | **Dirty** | YES (5 files) |
| 25 | /srv/pySysPass/.worktrees/t_eb2bb9b1 | wt/t_eb2bb9b1 | 480f6da | Clean | No |
| 26 | /srv/pySysPass/.worktrees/t_ed3497ad | wt/t_ed3497ad | be41dae | Clean | No |
| 27 | /srv/pySysPass/.worktrees/t_edddc1bd | pysyspass/t_edddc1bd-fix-pr-107-browser-acceptance-tests-sche | 94800b1 | Clean | No |
| 28 | /srv/pySysPass/.worktrees/t_f23ec9da | pysyspass/t_f23ec9da-fix-pr-110-mysql-8-test-isolation-failur | 15dbbc0 | **Dirty** | YES (4 files) |
| 29 | /srv/pySysPass/.worktrees/t_f9745e1a | dependabot/pip/python-deps-11668aa5f1 | 3211e44 | Clean | No |
| 30 | /tmp/main-repro | (detached) | 4fc61de | Detached | No |

---

## Phase B: Preservation — Complete

- **Recovery tags**: 30 tags created under `recovery/<worktree>/<sha>`
- **Git bundle**: `/tmp/pysyspass-recovery-20261217-042049.bundle` (1.9 MB, verified complete)
- **Stashes preserved**: 5 stashes (4 with meaningful content)
- **Uncommitted changes**: Documented per worktree

---

## Phase C: Reconciliation Plan — Classification Matrix

### Classification Key
- **ACTIVE**: Currently being developed / has open PR / assigned Kanban task
- **MERGED**: All changes integrated into main
- **READY_TO_MERGE**: CI green, review approved, awaiting merge gate
- **PARTIALLY_MERGED**: Some changes merged, others pending
- **UNMERGED**: Unique development work not in main
- **DIVERGED**: Conflicting/independent changes from main
- **DUPLICATE**: Equivalent changes exist elsewhere
- **OBSOLETE**: Superseded by verified implementation
- **ORPHANED**: No identifiable owner/task
- **BLOCKED**: Cannot proceed (dependency, CI failure, etc.)
- **UNKNOWN**: Requires further investigation

### Branch/Worktree Classification

| Branch / Worktree | Initial State | Unique Changes | Classification | Action | Validation | Final State |
|---|---|---|---|---|---|---|
| **pr111** (main worktree) | 480f6da + 8 uncommitted files | ServiceVault exception imports, audit column rename, backup crypto formatting, 2FA imports | **ACTIVE** (PR #111 open) | Commit & push; merge after CI green | ruff, pytest, CI | Merged to main |
| **wt/t_eb2bb9b1** | 480f6da (same as pr111) | None (identical to pr111) | **DUPLICATE** of pr111 | Remove worktree after pr111 merges | N/A | Removed |
| **pr106-work** | 4887e33 | PHP rollback test client ID fix | **READY_TO_MERGE** (PR #106 merged) | Already merged; remove worktree | N/A | Removed |
| **pr95-main-update** | c6bd6bd | Merge of origin/main + GOV-002B fixes | **PARTIALLY_MERGED** (some in main, some in PR #95) | Cherry-pick unique commits; close PR #95 | CI on PR #95 | Removed |
| **pr95-lint-fix** | 0882ad4 | Ruff lint fixes for GOV-002B | **MERGED** (in pr95-main-update) | Remove worktree | N/A | Removed |
| **pr/112-head** | 95ea6e0 | Frontend deps bump | **ACTIVE** (PR #112 open, Dependabot) | Let Dependabot manage | CI | Merged by Dependabot |
| **fix/audit-hmac-key-ci-scripts** | 7e400c6 | AUDIT_HMAC_KEY in CI scripts | **UNMERGED** (needed for PR #110) | Integrate into PR #110 branch | CI | Integrated |
| **fix/c7-spa03-token-validation** | 8fa3be3 | SECRET_KEY_PREVIOUS for JWT fail-closed | **READY_TO_MERGE** (PR #87 closed, code in main?) | Verify in main; remove if merged | Check main | Merged/Removed |
| **impl-041/emergency-security-gate** | 3cc9708 | Emergency auth exposure gate | **READY_TO_MERGE** (PR #85 closed) | Verify merged; remove worktree | Check main | Removed |
| **impl-041/emergency-auth-behaviours** | 2df59b1 | ADR-0014 emergency auth | **PARTIALLY_MERGED** (PR #79 closed, PR #85 closed) | Verify all in main; remove | Check main | Removed |
| **fix/production-readiness-foundations** | b2f481b | GOV-003 integration (IMPL-012/016/017/018/025/026/027/030/032/033) | **BLOCKED** (CI-red base, PR #96 closed) | Re-evaluate after CI-GREEN | N/A | Retain for rebase |
| **c4/backup-verify-fix** | 4183229 | C4: backup verify + Ed25519 sigs | **READY_TO_MERGE** (PR #86 closed) | Verify in main; remove | Check main | Removed |
| **docs/gov-002-owner-decisions** | a81b275 | GOV-002 decisions ADR | **READY_TO_MERGE** (PR #89 merged) | Remove worktree | N/A | Removed |
| **docs/agents-md-extension-tables** | 9b49cf9 | Python extension tables doc | **MERGED** (PR #94 merged) | Remove worktree | N/A | Removed |
| **feature/TEST-015-php-rollback-pr98** | c4c44c5 | PHP rollback test $TOKEN fix | **MERGED** (PR #104 closed) | Remove worktree | N/A | Removed |
| **impl-035/coordinated-schema-mutation-lock** | d2b9642 | Schema mutation lock (IMPL-035) | **MERGED** (PR #78 merged) | Remove worktree | N/A | Removed |
| **IMPL-039** | d7641d2 | Coordinated schema mutation lock (alt) | **DUPLICATE** of impl-035 | Remove worktree | N/A | Removed |
| **fix/impl-017-parity-gate-remediation** | 064bb78 | PHP sessions table exclusions | **UNMERGED** (test fix) | Cherry-pick if needed; remove | Test | Retain/Removed |
| **pysyspass/t_07963b83-update-stale-alembic-version-expectation** | af9a17e | Test alembic version 002/005→007 | **MERGED** (in main via af9a17e) | Remove worktree | N/A | Removed |
| **pysyspass/t_1e371e0c-fix-pr-107-ruff-lint-errors-n818-excepti** | 24df46b | Backup crypto exception rename (N818) | **MERGED** (in main via pr111) | Remove worktree | N/A | Removed |
| **t_1e7c5e3f-pr107-rebase** | 63b30f2 | Dependabot python-deps rebase | **ACTIVE** (PR #107 open) | Rebase onto main; update PR | CI | Merged by Dependabot |
| **pysyspass/t_2c271edc-add-audit_hmac_key-to-ci-stack-scripts-e** | af9a17e | AUDIT_HMAC_KEY in stack scripts | **MERGED** (in fix/audit-hmac-key-ci-scripts) | Remove worktree | N/A | Removed |
| **pysyspass/t_48c9992d-qa-pr-112-dependabot-frontend-deps** | af9a17e | QA for PR #112 | **ACTIVE** (PR #112 open) | Remove after PR #112 merges | N/A | Removed |
| **pysyspass/t_4a58a6e5-impl-044b-implement-gov-002b-provisionin** | fbfd090 + dirty | GOV-002B provisioning grants (PR #95) | **ACTIVE** (PR #95 closed but has follow-up) | Commit dirty; rebase onto main | CI | Retain |
| **pysyspass/t_4f59619d-impl-028-pr-81-fix-backup_crypto.py-perm** | 5dc1fbd | Backup keyring permission fix | **MERGED** (in main via af9a17e) | Remove worktree | N/A | Removed |
| **pysyspass/t_53acc7b2 / pr106-work** | 4887e33 | PHP rollback login fix | **MERGED** (PR #106) | Remove worktree | N/A | Removed |
| **dependabot/docker/container-images-7150f45fc0** | 4abbb8f | Container image updates | **ACTIVE** (PR #108 open) | Let Dependabot manage | CI | Merged by Dependabot |
| **pysyspass/t_793be820-cherry-pick-event_metadata-migration-fix** | af9a17e | Cherry-pick event_metadata fix | **MERGED** (in pr111/pr95-main-update) | Remove worktree | N/A | Removed |
| **pysyspass/t_989fd2d2-impl-028-pr-81-fix-npm-audit-vulnerabili** | 02f4d34 | npm audit fixes + gitleaks ignores | **MERGED** (in main via af9a17e) | Remove worktree | N/A | Removed |
| **pysyspass/t_9ae1cfbb-review-pr-112-dependabot-frontend-deps-a** | af9a17e | Review PR #112 | **ACTIVE** (PR #112 open) | Remove after PR #112 merges | N/A | Removed |
| **pysyspass/t_9d422860-fix-pytest-regression-on-pr-110-user-id** | 4fc61de | User id=1 fixture fix | **MERGED** (in main) | Remove worktree | N/A | Removed |
| **wt/t_b896b5aa** | af9a17e | Schema guard disable for e2e | **MERGED** (in main) | Remove worktree | N/A | Removed |
| **pysyspass/t_ea681bf8-fix-pre-existing-ci-failures-on-main-lin** | 9356ae4 + dirty | 4 pre-existing CI failures fix | **ACTIVE** (PR #110 open) | Commit dirty; push to PR #110 | CI | Retain |
| **pysyspass/t_eb2971e4-fix-pr-95-test-failures-backup_crypto-ex** | 0882ad4 + dirty | PR #95 test failures | **ACTIVE** (PR #95 follow-up) | Commit dirty; push | CI | Retain |
| **wt/t_ed3497ad** | be41dae | Service token e2e fixes (logout, scopes, audit) | **UNMERGED** (unique) | Integrate into PR #110/PR #95 | Test | Retain |
| **pysyspass/t_edddc1bd-fix-pr-107-browser-acceptance-tests-sche** | 94800b1 | Bootstrap DDL through schema guard | **UNMERGED** (test fix) | Cherry-pick if needed | Test | Retain |
| **pysyspass/t_f23ec9da-fix-pr-110-mysql-8-test-isolation-failur** | 15dbbc0 + dirty | MySQL test isolation (57 failures) | **BLOCKED** (Kanban: blocked) | Needs investigation | N/A | Retain |
| **dependabot/pip/python-deps-11668aa5f1** | 3211e44 | Python deps update | **ACTIVE** (PR #107 open) | Let Dependabot manage | CI | Merged by Dependabot |
| **t_85f9f5eb/repo (detached)** | 2df59b1 | impl-041 emergency auth | **DUPLICATE** | Remove | N/A | Removed |
| **t_e6eff26f (detached)** | 77ba66e | CodeQL fixes for PR #79 | **MERGED** (in PR #85) | Remove | N/A | Removed |
| **/tmp/main-repro (detached)** | 4fc61de | Main repro | **ORPHANED** (temp) | Remove | N/A | Removed |

---

## Stash Classification

| Stash | Content | Classification | Action |
|-------|---------|----------------|--------|
| stash@{0} | .worktrees/ scratch XML, submodule refs | **ORPHANED** (workspace artifacts) | Drop after verification |
| stash@{1} | docs/php-compatibility-checklist.md + scripts/load_test.py | **UNMERGED** (doc update + load test enhancement) | Apply to main worktree |
| stash@{2} | config.py SECRET_KEY_PREVIOUS/SERVICE_VAULT_KEY + db/base.py lazy engine | **PARTIALLY_MERGED** (config in main, lazy engine unique) | Cherry-pick lazy engine |
| stash@{3} | .gitignore keyring exclusions + AGENTS.md ADR section | **PARTIALLY_MERGED** (gitignore in main, AGENTS.md unique) | Apply AGENTS.md addition |
| stash@{4} | (empty) | **EMPTY** | Drop |

---

## Kanban Task Reconciliation

### Active/Blocked Tasks Requiring Action

| Task ID | Title | Status | Assignee | Branch | Action |
|---------|-------|--------|----------|--------|--------|
| t_f23ec9da | Fix PR #110 MySQL 8 test isolation | blocked | night-coder-a | pysyspass/t_f23ec9da... | Investigate 57 failures; unblock |
| t_82102a32 | Fix PR #110 pytest failures (audit + MySQL) | blocked | builder | (no branch) | Create branch; implement |
| t_b75673da | Post APPROVED review on PR #98 | blocked | reviewer | (no branch) | Post review to unblock merge |
| t_7b0067b8 | Rebase PRs #107, #108, #109 onto main | todo | builder | — | Rebase after #98 merge |
| t_eb2971e4 | Fix PR #95 test failures | blocked | builder | pysyspass/t_eb2971e4... | Complete & push |
| t_8dd7ad47 | ops-watch: PR #95 decision | blocked | orchestrator | — | Resolve after t_eb2971e4 |
| t_33b67819 | Fix client ID in php-rollback-test.sh | blocked | builder | pysyspass/t_33b67819... | PR #106 merged; close |
| t_76bf1c18 | Evaluate PR #99 (SECRET_KEY_PREVIOUS) | todo | builder | — | Evaluate after #79 |
| t_603b32b1 | Merge PR #98 (CI-GREEN) | blocked | maintainer | — | Merge after review |
| t_cdd582bc | Rebase & merge PR #89 | blocked | maintainer | — | PR #89 merged; close |
| t_f4267421 | Rebase & merge PR #94 | blocked | maintainer | — | PR #94 merged; close |

### Done Tasks (verification only)
- All `ops-watch` tasks: done
- t_1e7c5e3f (PR #107 rebase): done → PR #107 still open
- t_5b790645 (PR #108 rebase): done → PR #108 still open
- t_53acc7b2 (PR #106 fix): done → PR #106 merged
- t_07963b83 (alembic version): done → in main
- t_2c271edc (AUDIT_HMAC_KEY): done → in fix/audit-hmac-key-ci-scripts
- t_793be820 (event_metadata cherry-pick): done → in pr111
- t_9d422860 (pytest regression): done → in main
- t_b896b5aa (PR #111 CI fix): done → in pr111
- t_ed3497ad (service token e2e): done → wt/t_ed3497ad
- t_eb2bb9b1 (event_metadata migration): done → pr111
- t_989fd2d2 (npm audit): done → in main
- t_4f59619d (backup_crypto perm): done → in main
- t_48c9992d (QA PR #112): done → PR #112 open
- t_9ae1cfbb (Review PR #112): done → PR #112 open

---

## Phase D: Integration Plan (Priority Order)

### Immediate (No approval needed — already authorized)

1. **Commit & push pr111 uncommitted changes** → triggers CI on PR #111
2. **Clean up duplicate worktrees**: wt/t_eb2bb9b1, wt/t_b896b5aa, wt/t_53acc7b2, pr106-work, pr95-lint-fix, t_07963b83, t_1e371e0c, t_4f59619d, t_793be820, t_989fd2d2, t_9ae1cfbb, t_9d422860, t_f9745e1a, t_85f9f5eb/repo, t_e6eff26f, /tmp/main-repro
3. **Apply stash@{1}** (php-compatibility-checklist + load_test) to main worktree
4. **Cherry-pick stash@{2} lazy engine** from db/base.py to main
5. **Apply stash@{3} AGENTS.md addition** to main worktree

### Requires PR Merge / Human Approval

6. **PR #111**: Wait for CI green → merge gate merges (after review + QA)
7. **PR #110** (pysyspass/t_ea681bf8...): Commit dirty changes → push → CI
8. **PR #95 follow-up** (t_eb2971e4): Commit dirty changes → push → CI
9. **PR #107** (dependabot python-deps): Rebase onto main after #98 merge
10. **PR #108** (dependabot container-images): Rebase onto main after #98 merge
11. **PR #112** (dependabot frontend-deps): Auto-merge when CI green
12. **PR #98** (CI-GREEN): Post APPROVED review (t_b75673da) → merge gate
13. **wt/t_ed3497ad** (service token e2e): Create PR from be41dae → integrate into PR #110 or #95
14. **t_edddc1bd** (bootstrap DDL fix): Cherry-pick 94800b1 if needed

### Investigation Required

15. **t_f23ec9da** (MySQL 8 isolation): Diagnose 57 failures; unblock
16. **t_82102a32** (PR #110 remaining): Create branch; implement audit gaps + fixture collision fix
17. **fix/production-readiness-foundations**: Re-evaluate after CI-GREEN baseline established

---

## Phase E: Cleanup (Post-Integration)

- Remove all verified redundant worktrees (see list above)
- Prune stale remote-tracking: `origin/impl-028/ci-integrity: gone`, etc.
- Delete fully integrated local branches (merged to main)
- Drop stash@{0}, stash@{4} (orphaned/empty)
- Keep stash@{1}, stash@{2}, stash@{3} until changes applied

---

## Phase F: Final Verification

- Re-run full inventory
- Confirm no legitimate work lost
- Verify main is consistent and validated
- Document remaining blockers

---

## Recovery Artifacts

| Artifact | Location | Purpose |
|----------|----------|---------|
| Recovery tags | `recovery/<worktree>/<sha>` | Per-worktree HEAD recovery |
| Git bundle | `/tmp/pysyspass-recovery-20261217-042049.bundle` | Full history backup |
| Stashes | `git stash list` | Uncommitted WIP preservation |
| This report | `docs/reconciliation/reconciliation-report-20261217.md` | Audit trail |

---

## Pending Human Decisions

1. **PR #98 merge**: Requires APPROVED review (t_b75673da blocked)
2. **fix/production-readiness-foundations**: Rebase strategy after CI-GREEN
3. **t_f23ec9da unblocking**: Requires investigation of 57 MySQL test failures
4. **Dependabot PRs**: Auto-merge policy (currently manual)

---

## Recommended Next Steps

1. **Immediate**: Commit pr111 changes, push, clean duplicate worktrees
2. **Today**: Apply stashes, push PR #110/#95 fixes, post PR #98 review
3. **This week**: Resolve MySQL test isolation, complete PR #110, merge CI-GREEN
4. **Ongoing**: Let Dependabot manage PR #107, #108, #112, #113