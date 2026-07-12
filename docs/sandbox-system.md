# Sandbox System

The Sandbox System isolates untrusted files and analyzes runtime behavior.

## Behavior Monitoring
* **Process Tracking**: Observes subprocess spawns and privilege alterations.
* **Ransomware Protection**: Detects high-frequency file modifications and flags `.locked` mutations.
* **Auto Rollback**: Restores original state from secure snapshots upon malware identification.
