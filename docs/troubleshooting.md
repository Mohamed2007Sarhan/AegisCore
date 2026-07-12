# Troubleshooting Manual

Use this guide to diagnose platform failures.

## Common Scenarios

### Integrity Watchdog Alert
* **Issue**: Watchdog logs file hash mismatch.
* **Resolution**: Re-calculate baseline hash if config modifications were authorized.

### Failover Timeout
* **Issue**: Peer HA node fails to take command.
* **Resolution**: Inspect cluster network links; verify heartbeat transmission port.
