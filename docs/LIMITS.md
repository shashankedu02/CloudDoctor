# What CloudDoctor cannot do

- It reads policy documents. It does not talk to AWS, so it cannot see attachments, group membership or trust relationships you do not supply.
- Conditions are read but their values are never evaluated.
- Service control policies, session policies and resource-based policies are not modelled (resource policies are scanned as documents, not combined with identity policies).
- Severity is a heuristic ranking, not proof of exploitability. Service-wide wildcards (`service:*`) are all High, whether the service is IAM or Route 53 ([review](HELDOUT_REVIEW.md)).
- Service-role policies meant for AWS services look the same as policies for people, so they are flagged the same way.
- The escalation-pattern table has 33 entries from public research; it is not complete.
- The held-out check used one oracle (Pacu's method table) and a 2020 snapshot of AWS managed policies. It is spent: the current numbers are tuned ([HELDOUT.md](HELDOUT.md)).
- Role chains and effective-permission analysis are same-file only ([CHAINS.md](CHAINS.md)).
