# System Architecture

The Enterprise Autonomous Security Platform is designed to ingest telemetry logs, correlate security events, run collaborative AI analyst agents, and execute automated response policies.

## 1. Block Diagram

```mermaid
graph TD
    A[Logs Ingestion] --> B[Normalizers / Parsers]
    B --> C[Central Event Bus]
    C --> D[Correlation Engine]
    D --> E[Risk & Decision Engines]
    E --> F[AI SOC Agents]
    F --> G[Secure Execution Controller]
    G --> H[Host Isolation Sandbox]
```

## 2. Component Layout
* **Telemetry Collectors**: Pull events from Suricata, Zeek, Wazuh, and CrowdSec.
* **Core processing**: Normalizes, parses, and pushes to Event Bus.
* **Decision Engine**: Validates risk values against Policies.
* **AI SOC Team**: Collaborative analysis through a Shared Context Bus.
