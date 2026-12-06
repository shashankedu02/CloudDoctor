# Changelog

## 0.4.0
- `principal` command: escalation patterns across several policies with a permissions boundary and explicit Deny.
- `chains` command: multi-hop role-assumption paths to a full-admin principal.
- Six more escalation patterns (33 in total) for Pacu methods found missing by the held-out check.
- Broad `iam:PassRole` drops one severity step when `iam:PassedToService` limits the receiving service.
- Pattern compilation cached: a 10,000-statement policy went from 28 s to 0.6 s.
- Held-out protocol with predictions, frozen first run, tuned numbers and a false-positive review.

## 0.3.0
- CLI, SARIF output with schema check, CloudFormation and Terraform input, suggestions, public benchmark.
