<div align="center">

# 🛡️ AegisCore 🛡️
### *The Next-Generation Autonomous Security Operations Platform*

[![Go Version](https://img.shields.io/badge/Go-1.20%2B-blue.svg?style=for-the-badge&logo=go)](https://golang.org)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-Compatible-blue.svg?style=for-the-badge&logo=kubernetes)](https://kubernetes.io)
[![Status](https://img.shields.io/badge/Status-Production--Ready-success.svg?style=for-the-badge)](https://github.com)
[![Proprietary License](https://img.shields.io/badge/License-Proprietary--Rights-red.svg?style=for-the-badge)](LICENSE)

---

**AegisCore** is an enterprise-grade autonomous security monitoring, intelligence, and active response framework. It integrates heterogeneous network telemetry, runs real-time collaborative AI analyst agents, executes containerized sandbox analysis, and dynamically deploys virtual WAF patches.

[Features](#-key-features) • [Architecture](#-system-architecture) • [API Guide](#-api-routes) • [Legal & Licensing](#-proprietary-rights--licensing) • [Getting Started](#-getting-started)

---

</div>

## 🌟 Key Features

### 🧠 Collaborative AI SOC Analyst Loop
* **Multi-Agent Consensus**: Active communication between Commander, Threat Hunter, Malware Analyst, and Network Analyst Agents.
* **Shared Context Bus**: Resolves conflicting threat opinions and enforces validation scopes before applying mitigations.

### 🔄 High Availability Clustering
* **Leader Election**: Automated heartbeat monitoring and primary-secondary failover.
* **Event Deduplication**: Shared mutex mechanisms ensure no event is processed multiple times.

### 🧪 Behavior Sandbox & Rollback
* **Runtime Isolation**: Monitors process actions and flags ransomware file modification rate blocks.
* **Integrity Snapshots**: Reverts sandbox snapshots dynamically upon compromise detection.

### 🛡️ Platform Hardening & Zero Trust
* **Service Token Scopes**: Restricted RBAC permissions for inter-module calls.
* **File Watchdog**: SHA-256 integrity checkers to alert on unauthorized configuration mutations.

---

## 📐 System Architecture

AegisCore normalizes incoming logs from CrowdSec, Suricata, Zeek, and Wazuh collectors, running them through threat detection and decision loops.

```mermaid
flowchart TD
    subgraph Ingestion
        A[CrowdSec Logs] --> E[Central Event Bus]
        B[Suricata Eve] --> E
        C[Zeek Conn] --> E
        D[Wazuh OSSEC] --> E
    end
    
    subgraph Core Processing
        E --> F[Correlation Engine]
        F --> G[Risk Engine]
        G --> H[Decision Engine]
    end
    
    subgraph Collaborative SOC
        H --> I[AI Orchestrator]
        I --> J[AI SOC Team]
        J --> K[AI Guard Layer]
    end
    
    subgraph Active Response
        K --> L[Secure Execution]
        L --> M[Virtual Patching]
        L --> N[Sandbox Isolation]
    end
```

---

## ⚡ REST API Routes

AegisCore provides clean, secured REST endpoints for threat intelligence querying and platform health metrics:

| Endpoint | Method | Scope Required | Description |
| :--- | :--- | :--- | :--- |
| `/api/status` | `GET` | `None` | Service operational status. |
| `/cluster/status` | `GET` | `read:events` | High Availability nodes leadership state. |
| `/platform/health` | `GET` | `read:events` | Real-time CPU, RAM, and Health Index. |
| `/security/health` | `GET` | `read:events` | Self-protection and Zero Trust verify. |
| `/audit/report` | `GET` | `write:incidents` | SOC 2 & ISO 27001 compliance logs. |
| `/security/tests` | `GET` | `write:policies` | Weak password and header bypass scanner. |

---

## 🔒 Proprietary Rights & Licensing

AegisCore is **proprietary software**. All rights are strictly reserved.

> [!IMPORTANT]
> * **Exclusive Ownership**: Re-publishing, distributing, hosting, or uploading AegisCore under any other name or brand without explicit written consent is strictly prohibited.
> * **Derivative Works**: Third parties may modify or derive works from AegisCore **only** if substantial architectural and feature modifications are introduced. Simple cosmetic edits, re-branding, or renaming do not confer licensing rights.

Refer to the complete [LICENSE](LICENSE) file for more information.

---

## 🚀 Getting Started

### 1. Requirements
* Go version 1.20 or later.
* PostgreSQL database service.

### 2. Configure Environment
Copy `.env.example` to `.env` and fill in credentials:
```bash
cp .env.example .env
```

### 3. Build & Compile
Compile the AegisCore binary:
```bash
go build -o aegiscore ./cmd/main.go
```

### 4. Run Integration Tests
```bash
go test -v ./tests/...
```
