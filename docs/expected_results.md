# Expected results (All time)

Calculated independently from the generated files with Python, then used to describe what each search should show.

| Search | Expected result |
|---|---|
| Failed SSH logins (single value) | 72 |
| Brute force (10+ in 5 min) | One row: `203.0.113.7`, 46 failures within 5 minutes, 7 usernames tried |
| Possible compromise | One row: `203.0.113.7`, 46 failed, 1 accepted, account `deploy` |
| Password spray | One row: `203.0.113.99`, 13 distinct users, 13 attempts (1.0 per user) |
| Windows 4625 by IP | One row: `203.0.113.99`, 30 failures, 5 accounts |
| Impossible travel | Two rows for `alice`: Chennai to Frankfurt (about 7,586 km in 40 minutes), then back to Chennai on her next office login |
| Top targeted usernames | Spread across root, admin, test, oracle, ubuntu, postgres, deploy plus the 13 spray usernames |

Normal office logins use `198.51.100.10-14` and produce 2-3 isolated typo failures per user, which none of the thresholds should flag.
