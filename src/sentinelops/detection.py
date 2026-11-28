from __future__ import annotations
from sentinelops.models import Detection, SecurityEvent, Severity

class DetectionEngine:
    """Deterministic baseline detections; production rules should be versioned and tuned."""
    def evaluate(self, event: SecurityEvent) -> tuple[Detection, ...]:
        attrs = event.attributes or {}
        findings: list[Detection] = []
        if event.event_type == "authentication_failure" and int(attrs.get("failures_5m", "0")) >= 10:
            findings.append(Detection("SOC-AUTH-001", "Potential password spraying", Severity.HIGH,
                                      "T1110.003", "At least ten authentication failures were reported in five minutes."))
        if event.event_type == "cloud_credential_use" and attrs.get("new_country") == "true":
            findings.append(Detection("SOC-IAM-002", "Credential use from a new country", Severity.HIGH,
                                      "T1078", "Credential use originated from a country not previously observed by the source."))
        if event.event_type == "process_execution" and attrs.get("parent_process", "").lower() in {"winword.exe", "excel.exe", "outlook.exe"} and attrs.get("child_process", "").lower() in {"powershell.exe", "cmd.exe", "wscript.exe"}:
            findings.append(Detection("SOC-ENDPOINT-003", "Office spawned a script interpreter", Severity.CRITICAL,
                                      "T1204.002", "An Office process spawned a script-capable child process."))
        if event.event_type == "cloud_audit" and attrs.get("action") == "disable_logging":
            findings.append(Detection("SOC-CLOUD-004", "Cloud audit logging disabled", Severity.CRITICAL,
                                      "T1562.008", "A cloud control-plane event disabled audit logging."))
        return tuple(findings)
