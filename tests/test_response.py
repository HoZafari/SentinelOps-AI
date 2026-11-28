from sentinelops.response import ResponseGate, ResponseRequest


def req():
    return ResponseRequest("inc-1", "isolate_endpoint", "host-1", "agent-1", "Suspected malware")


def test_destructive_action_requires_approval():
    result = ResponseGate().evaluate(req())
    assert not result.permitted and result.state == "pending_approval"


def test_requester_cannot_approve_own_action():
    result = ResponseGate().evaluate(req(), approved_by="agent-1")
    assert not result.permitted


def test_distinct_approval_authorises_action():
    result = ResponseGate().evaluate(req(), approved_by="analyst-7")
    assert result.permitted
