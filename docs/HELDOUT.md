# Held-out check: current numbers (TUNED, not held-out)

The honest first-run result is frozen in [HELDOUT_FIRST_RUN.md](HELDOUT_FIRST_RUN.md). After it, six patterns were added for the six Pacu methods CloudDoctor lacked. Re-running now gives method-pair recall **138 of 138**, which is true **by construction** (patterns were added for exactly the missed methods), so it is not evidence of accuracy. Reproduce with:

```
python benchmark/heldout/run.py --policies <checkout of SummitRoute/aws_managed_policies at c50715d> --tuned
```

| Measure | First run (held out) | After adding patterns (tuned) |
|---|---|---|
| Policy recall | 52 of 52 | 52 of 52 |
| Method-pair recall | 113 of 138 (81.9%) | 138 of 138 (by construction) |
| Oracle-negative policies with an escalation note | 15 of 575 (2.6%) | 15 of 575 |

A new held-out figure needs a new corpus or a second oracle; this one is spent. See [HELDOUT_REVIEW.md](HELDOUT_REVIEW.md) for the false-positive review.
