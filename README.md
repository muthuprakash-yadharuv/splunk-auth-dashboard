# Splunk Authentication Dashboard

SOC L1 lab project: Splunk searches and a dashboard that detect common authentication attacks in SSH and Windows logs. The log data is **synthetic**, produced by a script in this repo, so you can reproduce everything without any real systems.

## Detections

| # | Detection | Technique (MITRE ATT&CK) |
|---|---|---|
| 1 | SSH brute force: 10+ failures from one IP within 5 minutes | T1110.001 Password Guessing |
| 2 | Possible compromise: many failures followed by a success from the same IP | T1110 then T1078 |
| 3 | Password spray: one IP tries many usernames, few attempts each | T1110.003 Password Spraying |
| 4 | Impossible travel: two successful logins too far apart for the time elapsed | T1078 Valid Accounts |
| 5 | Windows failed logons (EventCode 4625) per source IP: RDP spray | T1110.003 |

## Repo layout

```
generate_logs.py            creates the synthetic data
sample_data/auth.log        SSH logs (sourcetype linux_secure)
sample_data/windows_security.log   simplified Windows events (sourcetype winsec_sim)
sample_data/ip_geo.csv      synthetic IP -> city lookup for the impossible-travel search
splunk/searches.spl         all searches, commented
splunk/auth_dashboard.xml   Classic dashboard source
docs/expected_results.md    what each search should return
screenshots/                add your own screenshots here
```

## Setup

You need Splunk Enterprise (free trial) or Splunk Free installed locally.

1. **Create the index:** Settings > Indexes > New Index, name `auth_lab`.
2. **Load the SSH logs:** Settings > Add Data > Upload > choose `sample_data/auth.log`. Set sourcetype `linux_secure`, index `auth_lab`.
3. **Load the Windows events:** upload `sample_data/windows_security.log` with sourcetype `winsec_sim` (a new custom type is fine), index `auth_lab`.
4. **Add the lookup:** Settings > Lookups > Lookup table files > New, upload `sample_data/ip_geo.csv`. Set its sharing so searches can use it.
5. **Check the data:** run `index=auth_lab | stats count by sourcetype` over **All time**. The sample data is dated 1-10 December 2026.
6. **Create the dashboard:** Dashboards > Create New Dashboard > choose *Classic Dashboards*, then Edit > Source, and paste `splunk/auth_dashboard.xml`.

Compare each panel with `docs/expected_results.md`.

## About the data

- All IP addresses are from documentation ranges (RFC 5737), and the geo lookup is invented. No real people, hosts or attackers are involved.
- Windows events are simplified `key=value` lines, not the full Windows Event Log XML format.
- `generate_logs.py` uses a fixed random seed, so it produces the same data every time.

## Tuning notes

- Thresholds (10 failures, 8 usernames, 900 km/h) are starting points. Tune them against your own baseline.
- Impossible travel returns the outbound hop and the return hop for the same user. An analyst would treat these as one case.
- With real data, replace the lookup with `| iplocation src_ip`. VPN users and mobile networks cause false positives, so consider allow-listing.
- Searches 2 and 3 on the dashboard are the most urgent: a success after many failures means a password may have been guessed.

## Status

The generator and the expected results were checked with an independent Python calculation. The searches and dashboard XML have **not** been run inside a Splunk instance by the author of this template. Run them, fix any field-name differences in your version, and add your screenshots to `screenshots/`.

## License

MIT
