# Security Policy

## Core Security Guarantees
- **No direct cluster mutation**: Default Helm RBAC grants read-only verbs (`get`, `list`, `watch`).
- **Default dry-run mode**: `AEGIS_DRY_RUN=true` out of the box.
- **Hardened runtime**: Non-root UID/GID `10001`, dropped Linux capabilities, read-only root filesystem, and restrictive Kubernetes `NetworkPolicy`.
- **Zero hardcoded secrets**: Credentials are injected strictly via environment variables or secret stores.
- **Tamper-evident audit trail**: SHA-256 hash-chained ledger verified via `aegis verify-audit`.

## Reporting a Vulnerability
Please report suspected security vulnerabilities privately by contacting the repository maintainer on GitHub rather than opening a public issue. Include reproduction steps, impacted component, and proposed mitigation if available.
