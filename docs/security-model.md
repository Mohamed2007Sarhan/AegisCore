# Security Model

The security model assumes a Zero Trust posture inside internal service routes.

## Security Controls
* **Mutual TLS (mTLS)**: Enforces server-to-server and agent-to-server TLS mutual validations.
* **Role-Based Access (RBAC)**: Restricts API calls to allocated scopes (e.g. `read:events`, `write:policies`).
* **AI Guard Sanitization**: Intercepts prompt strings and filters injection scripts.
* **Integrity Watchdog**: Scans configuration files for unauthorized mutations.
