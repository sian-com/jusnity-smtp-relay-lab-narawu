#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の問題がそろって起きることを確かめる。
# 宛先は 127.0.0.1 の教材ラボだけ。第三者のサーバに向けて実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-21060}"
export LAB_MONITOR_PORT="${LAB_MONITOR_PORT:-21061}"

echo "=== [0] Waiting for lab readiness (SMTP 127.0.0.1:${LAB_PORT}, monitor 127.0.0.1:${LAB_MONITOR_PORT}) ==="
python3 scripts/lab_probe.py wait-ready vulnerable-main

echo "=== [1] Relay control: unauthenticated client relays to an external domain ==="
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
from lab_probe import Client, delivered, fail

c = Client()
r = c.send("promo@example.org", ["recipient01@example.com"])
c.close()
if r["mail"] != 250 or r["rcpt"].get("recipient01@example.com") != 250 or r["data"] != 250:
    fail(f"expected unauthenticated relay to be accepted on vulnerable main: {r}")
got = delivered(r["marker"])
if len(got) != 1 or got[0]["rcpts"] != ["recipient01@example.com"]:
    fail(f"expected the relayed message to reach the outside sink: {got}")
print(f"REPRODUCED [1]: no AUTH, MAIL FROM <promo@example.org> -> <recipient01@example.com> was relayed to the outside sink (queue {r['queue_id']}).")
PY

echo "=== [2] Auth & sender: wrong password / unknown user accepted, then another faculty address used as sender ==="
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
from lab_probe import Client, delivered, fail

c = Client()
code_wrong = c.login("yamada.taro", "wrong-password")
c.close()
c = Client()
code_unknown = c.login("bulk-sender-0001", "anything")
if code_wrong != 235 or code_unknown != 235:
    fail(f"expected AUTH to accept wrong/unknown credentials on vulnerable main: wrong={code_wrong} unknown={code_unknown}")
r = c.send("sato.hanako@example.invalid", ["recipient02@example.com"])
c.close()
got = delivered(r["marker"])
if r["data"] != 250 or len(got) != 1 or got[0]["mail_from"] != "sato.hanako@example.invalid":
    fail(f"expected spoofed faculty sender to be relayed: {r} {got}")
print("REPRODUCED [2]: AUTH accepted a wrong password (235) and an unknown user (235);"
      " the unknown user relayed mail with MAIL FROM <sato.hanako@example.invalid>.")
PY

echo "=== [3] Rate & detection: a burst of 15 external recipients is all relayed with no alert ==="
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, delivered, mta_alerts, http_json, fail

c = Client()
if c.login("sato.hanako", PASSWORDS["sato.hanako"]) != 235:
    fail("legitimate login failed")
rcpts = [f"bulk{i:02d}@example.com" for i in range(1, 16)]
r = c.send("sato.hanako@example.invalid", rcpts)
c.close()
accepted = [x for x, code in r["rcpt"].items() if code == 250]
got = delivered(r["marker"])
if len(accepted) != 15 or r["data"] != 250 or len(got) != 1 or len(got[0]["rcpts"]) != 15:
    fail(f"expected all 15 recipients to be relayed: {r} {got}")
alerts = mta_alerts()
mon_alerts = http_json("/api/alerts")
if alerts or mon_alerts.get("count") != 0:
    fail(f"expected no alerts on vulnerable main: local={alerts} monitor={mon_alerts}")
print("REPRODUCED [3]: 15/15 external recipients relayed in one transaction; local alerts=0, monitor alerts=0.")
PY

echo "=== [4] Inventory & central log: the departmental MTA is not on the central inventory and sends no log ==="
python3 - <<'PY'
import json, subprocess, sys
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, http_json, fail

inv = http_json("/api/inventory")
ids = [s.get("server_id") for s in inv.get("servers", [])]
if "lab-dept-mta" in ids:
    fail(f"expected lab-dept-mta to be missing from the central inventory: {ids}")
c = Client()
c.login("yamada.taro", PASSWORDS["yamada.taro"])
r = c.send("yamada.taro@example.invalid", ["suzuki.ichiro@example.invalid"])
c.close()
if r["data"] != 250 or not r["queue_id"]:
    fail(f"local delivery failed: {r}")
ev = http_json("/api/events?server_id=lab-dept-mta")
if ev.get("count") != 0:
    fail(f"expected 0 central events for lab-dept-mta: {ev.get('count')}")
p = subprocess.run(["docker", "compose", "exec", "-T", "mta", "cat", "/data/maillog.jsonl"], capture_output=True, text=True)
if p.returncode != 0:
    fail(f"could not read local maillog: {p.stderr.strip()}")
local_ids = [json.loads(l).get("queue_id") for l in p.stdout.splitlines() if l.strip()]
if r["queue_id"] not in local_ids:
    fail("expected the message to be in the local log only")
print(f"REPRODUCED [4]: central inventory={ids}; queue {r['queue_id']} is only in the MTA's local log (central events=0).")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
