from sentinelops.models import SecurityEvent, Severity
from sentinelops.triage import TriageService


def event(kind, attrs):
    return SecurityEvent("evt-1", "edr", kind, "user-1", "host-1", "2026-01-01T00:00:00Z", attributes=attrs)


def test_detects_password_spray_and_maps_mitre():
    result = TriageService().triage(event("authentication_failure", {"failures_5m": "14"}))
    assert result.severity == Severity.HIGH
    assert result.detections[0].mitre_technique == "T1110.003"
    assert result.requires_human_approval


def test_detects_office_child_process():
    result = TriageService().triage(event("process_execution", {"parent_process": "WINWORD.EXE", "child_process": "powershell.exe"}))
    assert result.severity == Severity.CRITICAL


def test_benign_event_is_low_and_retained():
    result = TriageService().triage(event("heartbeat", {}))
    assert result.severity == Severity.LOW
    assert not result.requires_human_approval
