# SentinelOps AI threat model

## Assets

Security events, identity and endpoint telemetry, incident evidence, response credentials, cloud control-plane access, and analyst approvals.

## Trust boundaries

1. Telemetry source to normalizer: event payloads may be malformed or forged.
2. Detection engine to agent: detection output is evidence, not an instruction.
3. Agent to response gate: recommendations are untrusted requests.
4. Approval service to executor: approver identity must be independently authenticated.
5. Executor to production: high-impact actions require least privilege, idempotency, rollback, and audit.

## Threats and mitigations

| Threat | Control | Residual risk |
|---|---|---|
| Alert manipulation | Typed normalised event contract | Source authentication/integrity are external |
| False-positive containment | Human approval for destructive actions | Analyst fatigue and approval errors |
| Agent self-approval | Requester/approver separation | Identity lifecycle and collusion risks remain |
| Detection evasion | Versioned deterministic baseline rules | Coverage is limited; tuning and adversarial evaluation required |
| Response abuse | Gate does not execute actions | Downstream executor must enforce its own authorization |

## Security invariants

- Model-generated recommendations never execute directly.
- Destructive actions require an independently authenticated approver.
- A requester cannot approve its own request.
- Every detection includes a rationale and technique reference.
