# Development Guide

This guide details how to extend and customize components.

## Adding Custom SOC Agents
1. Create your custom agent struct implementing the Orchestrator Interface.
2. Register the agent inside `ai-soc/soc.go`.
3. Map custom severity metrics inside tests.

## Running Tests
Run all unit and integration scenario test files:
```bash
go test -v ./tests/...
```
