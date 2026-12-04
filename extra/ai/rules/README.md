# The 8 AI rules - one file each

Each file:
- has the code for just that one rule,
- shows a normal case (rule stays quiet) and an attack case (rule fires),
- has a detailed pointwise explanation at the bottom.

Run one:
```
python extra/ai/rules/rule_3_early_release_probing.py
```

Run all of them: `python extra/run_all.py`

## The rules

| # | File | Rule | Points | Fires when |
| ---: | --- | --- | ---: | --- |
| 1 | rule_1_integrity_failure.py | INTEGRITY_FAILURE | 80 | 1+ tampering error in 1 hour |
| 2 | rule_2_auth_failure_burst.py | AUTH_FAILURE_BURST | 75 | 8+ failed logins in 10 min |
| 3 | rule_3_early_release_probing.py | EARLY_RELEASE_PROBING | 75 | 4+ too-early release tries in 1 hour |
| 4 | rule_4_blocked_paper_access.py | BLOCKED_PAPER_ACCESS | 70 | 2+ tries on a frozen paper / by a blocked user in 1 hour |
| 5 | rule_5_role_probing.py | ROLE_PROBING | 70 | 3+ actions outside the role in 1 hour |
| 6 | rule_6_off_hours_bulk_access.py | OFF_HOURS_BULK_ACCESS | 65 | night AND 5+ different papers in 1 hour |
| 7 | rule_7_high_request_rate.py | HIGH_REQUEST_RATE | 45 | 15+ requests in 10 min |
| 8 | rule_8_repeated_denials.py | REPEATED_DENIALS | 40 | 3+ denied requests in 10 min |

## How the score is made

- Score = points of the strongest rule that fired + 5 for each other rule that fired.
- Maximum 100.
- 70 or more = HIGH (admin may restrict the account).
- 40 to 69 = MEDIUM (admin reviews).
- Below 40 = LOW (no alert).

Example: Rohan clicks Release 5 times before 10:00
- Rule 3 fires (75) and rule 8 fires (40).
- Score = 75 + 5 = 80 -> HIGH.

## Good to know

- Every rule counts only ONE person's own events.
- Rules only look at the past, never the future.
- The numbers (8, 4, 3 ...) are our starting values. A real university would tune them.
- These are the same rules as the real project (`ai_detection/threatdetect/rules.py`). A test checks this.
- All 8 rules together, with the score: `extra/ai/02_rule_engine.py`.
- Every file ends with a formal "Algorithm" block (pseudocode, time sequence, cost).
- The whole AI pipeline, step by step: `extra/ai/ALGORITHM.md`.
