# Database Design

The platform uses PostgreSQL database adapter.

## Schema Models
* **SecurityEvent**: ID, Source, Severity, Timestamp, RawData.
* **Incident**: ID, IncidentType, RiskScore, TriggeredEvents, Status.
* **Decision**: ID, Action, Risk, Reason, Timestamp, Status.
* **AgentNode**: ID, Group, IP, PolicyApplied, Status.
* **MemoryRecord**: ID, Type, Content, Timestamp.
