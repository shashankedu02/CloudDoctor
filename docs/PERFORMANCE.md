# Performance

Measured on one machine: Linux x86_64, Python 3.13.18, a cloud sandbox with no other tuning. Best of 3 runs. Input: one policy with **10,000 statements** of 5 distinct actions each (50,000 actions, all distinct), `Resource: "*"`.

| Step | Time |
|---|---|
| `analyze_policy`, before the fix | 28.0 s |
| `analyze_principal`, before the fix | 45.8 s |
| `analyze_policy`, after | 0.59 s |
| `analyze_principal`, after | 0.68 s |

## What was wrong
Every action pattern was compiled to a regular expression on each use. Python's regex cache holds a few hundred entries, so a policy with many distinct wildcards recompiled the same patterns thousands of times. The fix caches compiled patterns (`lru_cache`, 131,072 entries). It was found by the 10,000-statement test added with the effective-permissions module, not by a user report.

## Reproduce
`pytest backend/tests/test_effective.py::test_ten_thousand_statements_finish_quickly` asserts a generous 20 s ceiling for slow CI runners. The table above is a single-machine measurement and will differ on yours.

## Not measured
Memory use, very long single actions, and the web API under concurrent load.
