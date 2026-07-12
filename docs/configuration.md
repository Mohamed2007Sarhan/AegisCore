# Configuration Settings

The system uses `config.yaml` to specify system parameters.

## Configuration Parameters

```yaml
server:
  port: 8080
  jwt_secret: "my-super-secret-jwt-key"

db:
  host: "localhost"
  port: 5432
  user: "postgres"

ai:
  orchestrator_enabled: true
  guard_enabled: true
```
* **server.jwt_secret**: JWT credential validation key.
* **ai.guard_enabled**: Toggles input prompt sanitization guards.
