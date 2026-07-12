# API Reference

The platform API server exposes standard JSON REST endpoints.

## Core Endpoints
* `GET /api/status`: Platform online status.
* `GET /api/events`: Lists parsed events.
* `GET /api/incidents`: Correlated incident reports.
* `GET /api/decisions`: Decided mitigation steps.
* `GET /cluster/status`: Cluster leadership status.
* `GET /agents/scale`: Connected agents count.
* `GET /platform/health`: Platform CPU and Health Score.
* `GET /deployment/status`: Kubernetes namespace details.
* `GET /security/health`: Watchdog and Zero Trust status.
* `GET /audit/report`: SOC 2 and ISO 27001 compliance logs.
