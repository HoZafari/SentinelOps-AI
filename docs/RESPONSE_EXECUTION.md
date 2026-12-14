# Response execution boundary

ResponseExecutor snapshots parameters as immutable JSON bytes, obtains an action-bound grant through the injected verifier, and calls only a registered handler after successful verification. The verifier must implement cryptographic verification, context binding and durable replay consumption (for example the AgentShield proof verifier). It must raise on denial; None and False also deny dispatch.

No actual endpoint, identity or cloud containment connector is provided. Production integrations must authenticate the caller, obtain trusted approval and policy context, use an approved handler with tenant/resource ACLs, and handle idempotency and reconciliation externally. Do not retry a consumed authorization automatically.
