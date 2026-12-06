# Effective permissions and role chains

Two commands look beyond a single policy file.

## `principal`: several policies, a boundary, explicit Deny
```
python -m app.cli principal a.json b.json --boundary boundary.json
```
All files are treated as policies of **one** principal. A recognised escalation pattern is reported when every needed action is allowed by some policy, allowed by the boundary (if given), and not fully denied. A Deny with no Condition and Resource `*` removes the action; a Deny with a Condition or limited Resource only marks the step "partly denied". Patterns allowed by the policies but stopped by the boundary or a Deny are listed as `blocked` with the reason. Exit code 1 if any pattern is reported.

## `chains`: multi-hop role assumption
```
python -m app.cli chains account.json     # see sample_policies/chains/three_hops.json
```
An edge A to role B needs **both** A's effective permissions to allow `sts:AssumeRole` on B's ARN and B's trust policy to name A, A's account root or `*`. A principal is "full admin" when its effective permissions include Action `*` on `*`. The report gives the shortest chain from each principal to a full-admin principal, at most 5 hops. Exit code 1 if any chain exists.

## What this does not model
Trust-policy Conditions (ExternalId, MFA, source IP), session policies and tags, service control policies, resource-based policies, NotAction/NotPrincipal, service principals, and anything not in the file. A chain here means "the policies you supplied line up", not "this can be exploited".
