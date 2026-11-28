from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class ResponseRequest:
    incident_id: str
    action: str
    target: str
    requested_by: str
    rationale: str

@dataclass(frozen=True)
class ResponseDecision:
    permitted: bool
    state: str
    reason: str

class ResponseGate:
    """Approval gate only; intentionally does not execute containment actions."""
    DESTRUCTIVE = {"disable_account", "isolate_endpoint", "revoke_credentials", "delete_resource"}

    def evaluate(self, request: ResponseRequest, *, approved_by: str | None = None) -> ResponseDecision:
        if request.action in self.DESTRUCTIVE:
            if not approved_by:
                return ResponseDecision(False, "pending_approval", "Destructive response requires human approval.")
            if approved_by == request.requested_by:
                return ResponseDecision(False, "denied", "Requester cannot approve their own response.")
        return ResponseDecision(True, "authorised_for_execution", "Response policy permitted the action.")
