# pySysPass Documentation

This directory organizes the project documentation by topic so the main repository README can stay focused on orientation and setup.

## Documentation Map

### Getting Started

- [../README.md](../README.md): project overview, warnings, quick start, and development basics
- [installation.md](installation.md): step-by-step installation, first-run setup, and verification
- [api/reference.md](api/reference.md): API reference and endpoint catalog

### Security

- [security/policy.md](security/policy.md): security model, key handling, and reporting guidance
- [security/scanning.md](security/scanning.md): local and CI-based security scanning workflow

### Development and Project Status

- [project/production-readiness-review-2026-10-23.md](project/production-readiness-review-2026-10-23.md): production readiness findings, validation evidence, release criteria, and GitHub milestones/issues
- [project/feature-completion.md](project/feature-completion.md): implemented feature notes and historical delivery summary
- [project/php-compatibility-checklist.md](project/php-compatibility-checklist.md): compatibility goals and parity checklist against sysPass PHP

### Architecture

- [adr/REGISTER.md](adr/REGISTER.md): ADR decision register with implementation and verification status per ADR
- [adr/0015-deployment-architecture-and-infrastructure-requirements.md](adr/0015-deployment-architecture-and-infrastructure-requirements.md): deployment architecture and infrastructure requirements
- [deployment.md](deployment.md): deployment guide

### Glossary

- [GLOSSARY.md](GLOSSARY.md): domain dictionary of concepts used across ADRs and documentation

### Threat Model

- [adr/0012-threat-model-and-trust-boundaries.md](adr/0012-threat-model-and-trust-boundaries.md): threat model, trust boundaries, and 40 categorized threats

### Audit

- [audit/](audit/): audit logging framework — schema, event dictionary, retention policy, incident response, alerting, query guide, compliance, access control

### Runbooks

- [runbooks/disaster-recovery.md](runbooks/disaster-recovery.md): disaster recovery procedures
- [backup-recovery.md](backup-recovery.md): backup and offline recovery

### Tests

- [tests/authorization-test-matrix.md](tests/authorization-test-matrix.md): authorization test matrix

## Notes

- `AGENTS.md` remains at the repository root because it is used as a tooling instruction file rather than reader-facing project documentation.
- The repository root is intentionally kept minimal. Reader-facing project documentation lives in this `docs/` tree, with `README.md` serving as the main entry point.

- [Backup and offline recovery](backup-recovery.md)
- [runbooks/backup-key-rotation.md](runbooks/backup-key-rotation.md): routine rotation of the AES-256-GCM backup encryption keyring with historical-backup recovery guarantees (ADR-0013 §8)
