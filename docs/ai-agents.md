# AI SOC Agents

The platform uses virtual AI SOC analysts collaborating via the Agent Orchestrator Opinion Bus.

## Agent Analyst Roles
* **Security Commander**: Reviewer of incident descriptions, scoring values, and consolidates final opinions.
* **Malware Analyst**: Inspects process trees, checks binaries against whitelists, and isolates anomalous actions.
* **Network Analyst**: Evaluates Zeek and Suricata telemetry streams for abnormal traffic behavior.
* **Threat Hunter**: Maps log entries against MITRE ATT&CK techniques.
