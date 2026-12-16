# SentinelOps AI

> **This repository is archived.** Its code moved into [AgentShield](https://github.com/HoZafari/AgentShield) as [`agentshield.integrations.soc`](https://github.com/HoZafari/AgentShield/tree/main/src/agentshield/integrations/soc), where it shares one proof format and test suite with the other controls. Install with `pip install -e .` from AgentShield and import `agentshield.integrations.soc`. This copy is kept read-only for history.

[![CI](https://github.com/HoZafari/SentinelOps-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/HoZafari/SentinelOps-AI/actions/workflows/ci.yml)

**Part of the [five-project agent security portfolio](https://github.com/HoZafari/AgentShield/blob/main/docs/PORTFOLIO.md).**

**Agent-assisted security operations: detection engineering, incident triage, and policy-gated response.** This project demonstrates how to apply deterministic security analytics and agent workflows without granting an AI agent unrestricted authority over production infrastructure.

> Status: research-grade reference implementation. Current release includes baseline detections, MITRE ATT&CK technique mapping, triage recommendations, and a human-approval gate. It does not connect to a live SIEM or execute containment actions.

## Capabilities

- Normalised security event model.
- Baseline detections for password spraying, suspicious Office child processes, unusual cloud credential use, and disabled cloud audit logging.
- MITRE ATT&CK technique references.
- Severity-based triage and explainable response recommendations.
- Human approval for destructive response actions.
- Separation of requester and approver identities.
- Proof-bound dispatch to explicitly registered handlers; no live containment connectors are provided.

## Verified response execution

The response executor snapshots parameters as immutable JSON and validates the exact action grant before dispatch. See [execution boundary](docs/RESPONSE_EXECUTION.md) and [action proof integration](docs/proof-carrying-actions-integration.md).

## Architecture

```mermaid
flowchart LR
  A[SIEM / EDR / Cloud Audit] --> B[Event Normalisation]
  B --> C[Detection Engine]
  C --> D[MITRE Mapping + Triage]
  D --> E[Analyst / Agent Investigation]
  E --> F[Response Policy Gate]
  F -->|low risk| G[Approved Executor]
  F -->|destructive| H[Human Approval]
  H --> G
  D --> I[Case Evidence / Audit]
```

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

## Example

```python
from sentinelops.models import SecurityEvent
from sentinelops.triage import TriageService

event = SecurityEvent(
    event_id="evt-1001", source="identity-provider", event_type="authentication_failure",
    actor="unknown", resource="tenant-login", timestamp="2026-01-01T00:00:00Z",
    attributes={"failures_5m": "18"},
)
print(TriageService().triage(event))
```

## Production integration requirements

- Add SIEM/EDR connectors with bounded ingestion, schema validation, and source authentication.
- Add event deduplication, correlation windows, suppression, and rule versioning.
- Evaluate detection precision/recall against labelled data and monitor drift.
- Persist cases and immutable evidence with retention controls.
- Bind the response gate to a separately authenticated approval service.
- Use a narrowly scoped executor with idempotency, rollback, rate limits, and full audit trails.
- Never let model output directly construct or execute privileged commands.

## Licence

Apache License 2.0. See `LICENSE`.
