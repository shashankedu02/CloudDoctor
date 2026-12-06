# Command line and GitHub code scanning

```
cd backend
python -m app.cli scan policy.json                    # readable report
python -m app.cli scan policies/ --format sarif -o clouddoctor.sarif
cat policy.json | python -m app.cli scan -            # standard input
```

Needs only the Python standard library plus PyYAML (for CloudFormation templates). Nothing is sent anywhere and policies are never executed. It also reads policies embedded in CloudFormation and Terraform files: see [IAC.md](IAC.md).

**Exit codes:** `0` nothing at or above `--fail-on` (default `high`), `1` at least one such finding, `2` a file could not be
read or is not a valid policy. Use `--fail-on never` to report without failing. Policies in infrastructure files that cannot be
analysed are reported as `NOT ANALYSED` and do not change the exit code, unless you add `--strict` (then exit `2`).

`--suggest` adds least-privilege diffs (see [SUGGESTIONS.md](SUGGESTIONS.md)); files are never changed.

**Formats:** `text` (file:line per finding), `json`, and `sarif` (2.1.0).

**SARIF check, and its limit:** `backend/tests/test_sarif_shape.py` checks the properties of the SARIF 2.1.0 specification that GitHub code scanning relies on (version, schema URL, driver and rules, `ruleIndex` pointing at the matching rule, valid levels, `security-severity` between 0 and 10, a location with `startLine` of at least 1, a 64-hex fingerprint). That test is a hand-written subset. Separately, CI validates the output against the official SARIF 2.1.0 JSON schema (`benchmark/validate_sarif.py`; offline it exits 2 and says nothing was validated), and `.github/workflows/code-scanning.yml` uploads the SARIF from the sample policies to GitHub code scanning; the upload step ran green. I could not read the resulting alerts list (the API needs a login), so open the repository's Security tab to see them.

**Full-wildcard statements:** a statement with `Action: "*"` also fires IAM-002 to IAM-008. Those findings are kept (counts and scores are unchanged) but carry `covered_by: "IAM-001"` in JSON and `coveredBy` in SARIF, and the text report prints them as one line.

## SARIF mapping

| CloudDoctor severity | SARIF `level` | `security-severity` |
|---|---|---|
| Critical | error | 9.0 |
| High | error | 7.5 |
| Medium | warning | 5.0 |
| Low, Informational | note | 3.0, 0.0 |

`security-severity` is CloudDoctor's own ordering so GitHub can sort alerts. It is **not** a CVSS score. Each result points at
the line where the offending statement starts, and carries a stable fingerprint (file, rule, Sid or index, matched actions)
so alerts are not re-opened when other lines move.

## Use in GitHub Actions

```yaml
- run: python -m app.cli scan policies/ --format sarif -o clouddoctor.sarif --fail-on never
  working-directory: backend
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: backend/clouddoctor.sarif }
```

## What is tested, and what is not

Tested: exit codes, folder and stdin input, line numbers (including braces inside strings), SARIF structure, rule indexes and
fingerprint stability. **Not tested:** upload to a real GitHub code-scanning dashboard, and validation against the official
SARIF JSON schema (the schema could not be fetched in the build environment). Findings keep the existing caveat: heuristic
checks, not a full IAM evaluation.

## Resource and trust policies (IAM-011, IAM-012, IAM-013)

CloudDoctor reads `Principal` on bucket and role-trust statements. A statement that allows `Principal: "*"` (or
`{"AWS": "*"}`) with no scoping condition is **IAM-011** (High); the same for `sts:AssumeRole*` is **IAM-012** (Critical); and the same on write, delete, send or decrypt-class actions (S3, SQS, SNS, KMS, Secrets Manager, ECR) is **IAM-013** (Critical), so a public read-only bucket is IAM-011 only.
A condition on `aws:PrincipalOrgID`, `aws:PrincipalArn`, `aws:SourceArn`, `aws:SourceVpce`, `sts:ExternalId` and similar keys
suppresses the finding. **Limits:** the check looks only for the presence of such a key, not whether its value is actually
restrictive; it does not evaluate Deny statements elsewhere, S3 Block Public Access, or other policy layers, so IAM-011 is a
heuristic. `NotPrincipal` and unrecognised principal shapes are still reported as IAM-010. No AWS documentation citations are
attached to these rules yet.
