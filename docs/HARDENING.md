# Hardening: what was tried and what it found

CloudDoctor reads files other people wrote, so the readers (`backend/app/iac.py`, the policy parser) are tested with damaged and hostile
input. Inputs come from fixed seeds, so every failure can be reproduced. This is evidence that the code survives these inputs; it is not a
proof that no input can break it.

## What the tests do (`backend/tests/test_hardening.py`)

| Test | Input | Requirement |
|---|---|---|
| Mutated templates | 2,500 copies of the sample templates with 1–8 random edits (deleted, duplicated, swapped, inserted or cut characters; junk such as `${`, `<<EOF`, `!Sub`, NUL) | a result or a documented `IacError` / `PolicyValidationError`, nothing else |
| Speed | 800 more mutated templates | slowest call under 0.5 s on the test machine |
| Random policies | 4,000 policy-shaped objects, mostly well formed, with wrong-typed values in random fields | a serialisable result or a `PolicyValidationError` |
| Pathological files | 15 cases: 3,000-deep JSON and YAML, 500-level block nesting, a YAML alias bomb, `!!python/object` tags, brace, quote and `${` floods in Terraform, an unterminated heredoc, `dynamic` blocks, files over the 1 MB cap, 5,000 statements, NUL bytes | each finishes in under 5 s with a result or a documented error |

## What it found (all fixed, each with a regression test)

1. **`Effect` given as a list or object** (`"Effect": ["Allow"]`): the validator tested set membership on an unhashable value and raised
   `TypeError`, which the API would not have turned into a validation error. Now a `PolicyValidationError`.
2. **A control character (NUL) inside a YAML template**: the YAML reader rejected it while the loader was being built, outside the
   `try`, so a raw YAML error escaped instead of the documented `IacError`. Now caught.
3. **Deeply nested YAML** (thousands of `[`, or hundreds of indented levels): `RecursionError` inside the YAML composer, before the
   `MAX_DEPTH` check could run. Now reported as "document is nested too deeply to read".

## Not covered

- The mutations are character-level on two sample files plus the listed generators; real-world templates are far more varied.
- Timing is from one machine.
- `test_api.py` (the HTTP layer) was not run in this environment because FastAPI is not installed here; CI runs it.
- No coverage-guided fuzzer (such as Atheris) was used.

Reproduce: `cd backend && python -m pytest tests/test_hardening.py`
