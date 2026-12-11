#!/usr/bin/env python3
"""Generate synthetic authentication logs for the Splunk lab.

Creates, in ./sample_data:
  auth.log               SSH log lines (sourcetype linux_secure)
  windows_security.log   simplified Windows logon events as key=value lines
  ip_geo.csv             lookup: synthetic IP -> city / country / lat / lon

All IPs use documentation ranges (RFC 5737). All data is fictional.
Scenarios are injected so the dashboard searches have something to find:
  1. SSH brute force from one IP, ending in a successful login
  2. SSH password spray: one attempt per user across many users
  3. Impossible travel: the same user logs in from two distant cities
  4. RDP password spray against Windows (EventCode 4625)
"""
import csv
import os
import random
from datetime import datetime, timedelta, timezone

random.seed(27001)
TZ = timezone(timedelta(hours=5, minutes=30))
START = datetime(2026, 12, 1, 0, 0, 0, tzinfo=TZ)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_data")
os.makedirs(OUT, exist_ok=True)

USERS = ["alice", "bob", "carol", "dave", "erin"]
OFFICE = {"alice": "198.51.100.10", "bob": "198.51.100.11", "carol": "198.51.100.12",
          "dave": "198.51.100.13", "erin": "198.51.100.14"}
GEO = [  # ip, city, country, lat, lon  (synthetic mapping)
    ("198.51.100.10", "Chennai", "IN", 13.0827, 80.2707),
    ("198.51.100.11", "Chennai", "IN", 13.0827, 80.2707),
    ("198.51.100.12", "Chennai", "IN", 13.0827, 80.2707),
    ("198.51.100.13", "Chennai", "IN", 13.0827, 80.2707),
    ("198.51.100.14", "Chennai", "IN", 13.0827, 80.2707),
    ("192.0.2.50", "Frankfurt", "DE", 50.1109, 8.6821),
    ("203.0.113.7", "Unknown host A", "ZZ", 0.0, 0.0),
    ("203.0.113.99", "Unknown host B", "ZZ", 0.0, 0.0),
]

ssh = []    # (datetime, line)
win = []

def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S%z")[:-2] + ":" + dt.strftime("%z")[-2:]

def ssh_line(dt, msg, pid=None):
    pid = pid or random.randint(1000, 30000)
    ssh.append((dt, f"{ts(dt)} web01 sshd[{pid}]: {msg}"))

def accepted(dt, user, ip):
    ssh_line(dt, f"Accepted password for {user} from {ip} port {random.randint(40000, 65000)} ssh2")

def failed(dt, user, ip, valid=True):
    inv = "" if valid else "invalid user "
    ssh_line(dt, f"Failed password for {inv}{user} from {ip} port {random.randint(40000, 65000)} ssh2")

# Normal activity: weekdays, 09:00-18:00 office logins, occasional typo
for day in range(10):
    base = START + timedelta(days=day)
    if base.weekday() >= 5:
        continue
    for u in USERS:
        for _ in range(random.randint(1, 3)):
            t = base + timedelta(hours=random.randint(9, 17), minutes=random.randint(0, 59), seconds=random.randint(0, 59))
            if random.random() < 0.15:
                failed(t - timedelta(seconds=8), u, OFFICE[u])
            accepted(t, u, OFFICE[u])

# 1. Brute force from 203.0.113.7 on 2026-12-04 around 02:10, 45 attempts, then success on 'deploy'
t0 = START + timedelta(days=3, hours=2, minutes=10)
targets = ["root", "admin", "test", "oracle", "ubuntu", "postgres"]
for i in range(45):
    u = random.choice(targets)
    failed(t0 + timedelta(seconds=i * 2 + random.randint(0, 1)), u, "203.0.113.7", valid=(u in ("root", "ubuntu")))
failed(t0 + timedelta(seconds=96), "deploy", "203.0.113.7")
accepted(t0 + timedelta(seconds=101), "deploy", "203.0.113.7")

# 2. Password spray from 203.0.113.99 on 2026-12-06: 1-2 tries against many users, slow
t1 = START + timedelta(days=5, hours=14, minutes=5)
spray_users = USERS + ["admin", "guest", "support", "info", "backup", "finance", "hr", "sales"]
for i, u in enumerate(spray_users):
    failed(t1 + timedelta(minutes=i * 3), u, "203.0.113.99", valid=(u in USERS))

# 3. Impossible travel: alice from Chennai at 09:00 and from Frankfurt 40 minutes later (2026-12-08)
t2 = START + timedelta(days=7, hours=9)
accepted(t2, "alice", "198.51.100.10")
accepted(t2 + timedelta(minutes=40), "alice", "192.0.2.50")

# 4. Windows RDP spray: EventCode 4625 across accounts from 203.0.113.99 on 2026-12-05
t3 = START + timedelta(days=4, hours=22)
for i in range(30):
    u = random.choice(["Administrator", "alice", "bob", "svc_backup", "guest"])
    win.append((t3 + timedelta(seconds=i * 5),
                f"{(t3 + timedelta(seconds=i*5)).strftime('%Y-%m-%d %H:%M:%S')} EventCode=4625 "
                f"Account_Name={u} Logon_Type=10 Source_Network_Address=203.0.113.99 Workstation=WIN-RDP01 "
                f"Failure_Reason=\"Unknown user name or bad password\""))
# Normal Windows logons
for day in range(10):
    base = START + timedelta(days=day)
    if base.weekday() >= 5:
        continue
    for u in ("alice", "bob", "carol"):
        t = base + timedelta(hours=random.randint(9, 11), minutes=random.randint(0, 59))
        win.append((t, f"{t.strftime('%Y-%m-%d %H:%M:%S')} EventCode=4624 Account_Name={u} Logon_Type=2 "
                       f"Source_Network_Address={OFFICE[u]} Workstation=WIN-{u.upper()}"))

ssh.sort(key=lambda x: x[0]); win.sort(key=lambda x: x[0])
with open(os.path.join(OUT, "auth.log"), "w") as f:
    f.write("\n".join(l for _, l in ssh) + "\n")
with open(os.path.join(OUT, "windows_security.log"), "w") as f:
    f.write("\n".join(l for _, l in win) + "\n")
with open(os.path.join(OUT, "ip_geo.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["ip", "city", "country", "lat", "lon"]); w.writerows(GEO)

print(f"auth.log: {len(ssh)} lines | windows_security.log: {len(win)} lines | ip_geo.csv: {len(GEO)} rows")
