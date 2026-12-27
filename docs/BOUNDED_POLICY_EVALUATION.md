# Bounded policy-layer evaluation

This offline analysis API evaluates concrete requests under a deliberately narrow
subset of explicitly supplied identity, boundary and session policy documents.
It supports unconditional exact and single trailing-wildcard Action/Resource
patterns. Identity grants union, supplied boundary and session grants intersect,
and supported explicit Deny takes precedence. Unsupported or malformed inputs
are UNKNOWN unless a supported explicit Deny already applies.

```python
from aws_agent_identity_guard.policy_layers import evaluate_supplied_layers

result = evaluate_supplied_layers(
    action="s3:GetObject",
    resource="arn:aws:s3:::example-bucket/object",
    identity=['{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}'],
)
print(result["decision"])
print(result["effective_permissions"])  # UNKNOWN
```

No live AWS calls, policy discovery, resource-policy evaluation, SCP/RCP
evaluation, condition/variable semantics, service-specific request semantics,
or deployed principal identity is established. This result must not authorize
a real operation. It is not a replacement for AWS authorization or simulation.

Run `python -m pytest tests/test_policy_layers.py -q` to reproduce the focused
tests. Results remain unverified until the exact-source CI completes.
