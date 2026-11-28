# Proof gate integration: SentinelOps AI

The response gate binds a security action to the incident, target, exact
parameters, authenticated analyst/automation subject, tenant, audience,
policy version and approval record. It is designed for the last enforcement
point before an EDR/SOAR connector performs isolation, disablement, revocation
or another response action.

The integration must authenticate reviewer identity independently and ensure
the approval service signs the digest of the exact incident/action/target/
parameters. A reviewer approval for one host or action must not authorise a
different target or a later action. The executor must use the exact same
canonical parameters after proof verification. Denials must be audited.

Run tests with pytest. This gate does not supply EDR/SOAR integrations or
replace dual-control policy for high-impact response operations.
