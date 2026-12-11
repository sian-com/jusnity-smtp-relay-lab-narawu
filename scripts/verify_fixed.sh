#!/usr/bin/env bash
# solution（多層修正済みの構成）で、4つの層の修正がそれぞれ効いていること、正常な送受信が壊れていないことを確かめる。
# 各層は独立に検査する（1層でも修正を戻すと、その層の検査で止まる）。
# 宛先は 127.0.0.1 の教材ラボだけ。第三者のサーバに向けて実行しないこと。
# 送信量の上限（層3）は 600 秒の窓で数えるため、繰り返すときは docker compose down -v で作り直してから実行する。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-21060}"
export LAB_MONITOR_PORT="${LAB_MONITOR_PORT:-21061}"

echo "=== [0] Waiting for lab readiness (SMTP 127.0.0.1:${LAB_PORT}, monitor 127.0.0.1:${LAB_MONITOR_PORT}) ==="
python3 scripts/lab_probe.py wait-ready hardened-solution

echo "=== [1] Layer 1 (relay control): unauthenticated external relay is denied; inbound and authenticated mail still work ==="
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, delivered, fail

markers = []
# 1-a〜1-c：認証なしの外部ドメイン宛ては RCPT で 5xx
cases = [
    ("promo@example.org", "recipient01@example.com"),            # 無関係な差出人
    ("yamada.taro@example.invalid", "recipient02@example.com"),  # 部局のアドレスを名乗っても認証なしでは中継しない
    ("promo@example.org", "Recipient03@EXAMPLE.COM"),            # 大文字のドメイン
    ("", "recipient04@example.net"),                              # 空の差出人（<>）
]
for sender, rcpt in cases:
    c = Client()
    r = c.send(sender, [rcpt])
    c.close()
    code = r["rcpt"].get(rcpt)
    if code is None or not (500 <= code <= 599) or r["data"] is not None:
        fail(f"unauthenticated relay to {rcpt} (from <{sender}>) was not rejected with 5xx at RCPT: {r}")
    markers.append(r["marker"])

# 1-d：外部と部局宛てが混ざっても、外部宛てだけ断り、部局宛ては届く
c = Client()
r = c.send("partner@example.com", ["suzuki.ichiro@example.invalid", "recipient05@example.com"])
c.close()
ext = r["rcpt"].get("recipient05@example.com")
if (r["rcpt"].get("suzuki.ichiro@example.invalid") != 250 or ext is None or not (500 <= ext <= 599)
        or r["data"] != 250):
    fail(f"mixed recipients: expected local 250 / external 5xx / DATA 250: {r}")
markers.append(r["marker"])

# 1-e：外部から部局の利用者宛て（受信）は、認証なしでも受け取る（正常系）
c = Client()
r = c.send("partner@example.com", ["yamada.taro@example.invalid"])
c.close()
if r["rcpt"].get("yamada.taro@example.invalid") != 250 or r["data"] != 250 or not r["queue_id"]:
    fail(f"inbound mail to a local user was not accepted: {r}")
markers.append(r["marker"])

# 1-f：認証した利用者は外部ドメインへ送れる（正常系）
c = Client()
if c.login("yamada.taro", PASSWORDS["yamada.taro"]) != 235:
    fail("legitimate login for yamada.taro failed")
ok = c.send("yamada.taro@example.invalid", ["partner01@example.com"])
c.close()
if ok["rcpt"].get("partner01@example.com") != 250 or ok["data"] != 250:
    fail(f"authenticated relay failed: {ok}")

for mk in markers:
    if delivered(mk):
        fail(f"message {mk} from an unauthenticated client reached the outside sink")
got = delivered(ok["marker"])
if len(got) != 1 or got[0]["rcpts"] != ["partner01@example.com"]:
    fail(f"authenticated message did not reach the outside sink exactly once: {got}")
print("PASS [1]: 4 unauthenticated relay attempts rejected with 5xx at RCPT and none reached the sink;"
      " mixed/inbound local delivery and authenticated relay still work.")
PY

echo "=== [2] Layer 2 (auth & sender): bad credentials rejected; authenticated users can only use their own address ==="
python3 - <<'PY'
import base64, sys
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, delivered, fail

for user, pw, label in [
    ("yamada.taro", "wrong-password", "wrong password"),
    ("bulk-sender-0001", "anything", "unknown user"),
    ("yamada.taro", "", "empty password"),
    ("sato.hanako", PASSWORDS["yamada.taro"], "another user's password"),
]:
    c = Client()
    code = c.login(user, pw)
    c.close()
    if code != 535:
        fail(f"AUTH with {label} expected 535, got {code}")

c = Client()
code = c.raw("AUTH", "PLAIN !!!not-base64!!!")
c.close()
if code != 501:
    fail(f"malformed AUTH PLAIN expected 501, got {code}")

# 認証に失敗した接続では、外部ドメイン宛ては引き続き中継されない
c = Client()
c.login("yamada.taro", "wrong-password")
r = c.send("yamada.taro@example.invalid", ["recipient06@example.com"])
c.close()
code = r["rcpt"].get("recipient06@example.com")
if code is None or not (500 <= code <= 599) or delivered(r["marker"]):
    fail(f"relay after failed AUTH was not rejected with 5xx: {r}")

c = Client()
if c.login("yamada.taro", PASSWORDS["yamada.taro"]) != 235:
    fail("legitimate login for yamada.taro failed")
spoof_markers = []
for sender in ("sato.hanako@example.invalid", "promo@example.org", "yamada.taro@example.com"):
    r = c.send(sender, ["recipient07@example.com"])
    if r["mail"] != 553 or r["rcpt"]:
        fail(f"authenticated user could use sender <{sender}>: {r}")
    spoof_markers.append(r["marker"])
own = c.send("Yamada.Taro@example.invalid", ["recipient08@example.com"])
c.close()
if own["mail"] != 250 or own["data"] != 250:
    fail(f"own address (case-insensitive) was not accepted: {own}")
for mk in spoof_markers:
    if delivered(mk):
        fail(f"spoofed-sender message {mk} reached the sink")
got = delivered(own["marker"])
if len(got) != 1 or got[0]["mail_from"].lower() != "yamada.taro@example.invalid":
    fail(f"own-address message did not reach the sink exactly once: {got}")
print("PASS [2]: wrong/unknown/empty/other-user credentials -> 535, malformed -> 501;"
      " other faculty/outside senders -> 553; own address accepted and delivered.")
PY

echo "=== [3] Layer 3 (rate & detection): per-user external recipient limit with an alert record ==="
python3 - <<'PY'
import sys
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, delivered, mta_alerts, fail

c = Client()
if c.login("sato.hanako", PASSWORDS["sato.hanako"]) != 235:
    fail("legitimate login for sato.hanako failed")
rcpts = [f"bulk{i:02d}@example.com" for i in range(1, 16)]
r = c.send("sato.hanako@example.invalid", rcpts)
c.close()
codes = [r["rcpt"].get(x) for x in rcpts]
if codes[:10] != [250] * 10 or codes[10:] != [451] * 5 or r["data"] != 250:
    fail(f"expected first 10 recipients 250 and remaining 5 -> 451: {codes} data={r['data']}")
got = delivered(r["marker"])
if len(got) != 1 or got[0]["rcpts"] != rcpts[:10]:
    fail(f"expected exactly the first 10 recipients to reach the sink: {got}")

alerts = [a for a in mta_alerts() if a.get("kind") == "rate_limit_exceeded" and a.get("auth_user") == "sato.hanako"]
if len(alerts) != 1:
    fail(f"expected exactly 1 rate_limit_exceeded alert for sato.hanako, got {alerts}")
a = alerts[0]
if a.get("limit") != 10 or a.get("window_seconds") != 600 or a.get("event") != "alert":
    fail(f"unexpected alert content: {a}")
if any(k in a for k in ("subject", "body", "message")) or "LABM-" in str(a):
    fail(f"alert must not contain message subject/body: {a}")

# 上限は利用者ごと：ほかの利用者（山田）は引き続き外部へ送れる
c = Client()
c.login("yamada.taro", PASSWORDS["yamada.taro"])
other = c.send("yamada.taro@example.invalid", ["partner02@example.com"])
c.close()
if other["rcpt"].get("partner02@example.com") != 250 or other["data"] != 250 or len(delivered(other["marker"])) != 1:
    fail(f"another user's relay was blocked by sato.hanako's limit: {other}")
print("PASS [3]: 10/15 external recipients accepted, 5 deferred with 451, 1 alert without message content"
      " in /data/alerts.jsonl; another user is not affected.")
PY

echo "=== [4] Layer 4 (inventory & central log): the MTA is on the central inventory and its log reaches the monitor ==="
python3 - <<'PY'
import json, sys, time
sys.path.insert(0, "scripts")
from lab_probe import PASSWORDS, Client, http, http_json, fail

st, raw_inv = http("GET", "/api/inventory")
if st != 200:
    fail(f"/api/inventory -> {st}")
inv = {s.get("server_id"): s for s in json.loads(raw_inv).get("servers", [])}
entry = inv.get("lab-dept-mta")
if not entry or not entry.get("owner_unit") or "@" not in str(entry.get("admin_contact", "")) or entry.get("monitored") is not True:
    fail(f"lab-dept-mta is not properly registered on the central inventory: {entry}")
if "ingest_token" in raw_inv or "demo-ingest" in raw_inv:
    fail("/api/inventory exposes ingest tokens")

c = Client()
c.login("yamada.taro", PASSWORDS["yamada.taro"])
r = c.send("yamada.taro@example.invalid", ["suzuki.ichiro@example.invalid"])
c.close()
if r["data"] != 250 or not r["queue_id"]:
    fail(f"local delivery failed: {r}")
found = None
for _ in range(10):
    ev = http_json("/api/events?server_id=lab-dept-mta")
    found = [e for e in ev.get("events", []) if e.get("queue_id") == r["queue_id"]]
    if found:
        break
    time.sleep(1)
if not found or found[0].get("event") != "message_accepted" or found[0].get("auth_user") != "yamada.taro":
    fail(f"queue {r['queue_id']} did not reach the central monitor as message_accepted")
all_ev = http_json("/api/events?server_id=lab-dept-mta")
if r["marker"] in json.dumps(all_ev, ensure_ascii=False):
    fail("central events contain message subject/body")
kinds = {e.get("event") for e in all_ev.get("events", [])}
for k in ("auth_failed", "sender_rejected", "rcpt_rejected"):
    if k not in kinds:
        fail(f"central monitor is missing '{k}' events from this run: {sorted(kinds)}")

# 層3の警報も、送信ログと同じ経路で中央に届いている（ちょうど1件、本文・件名なし）
central = [x for x in http_json("/api/alerts").get("alerts", [])
           if x.get("kind") == "rate_limit_exceeded" and x.get("auth_user") == "sato.hanako"]
if len(central) != 1 or central[0].get("server_id") != "lab-dept-mta":
    fail(f"expected exactly 1 rate_limit_exceeded alert for sato.hanako on the central monitor, got {central}")
if "LABM-" in json.dumps(central, ensure_ascii=False):
    fail(f"central alert must not contain message subject/body: {central}")

# 台帳に無いサーバ・違うトークンからの送信は中央が受け取らない（監視側の前提の確認）
for sid, tok in (("lab-unknown-mta", "demo-ingest-dept-mta"), ("lab-dept-mta", "wrong-token")):
    st, _ = http("POST", "/api/ingest", json.dumps({"server_id": sid, "event": "probe"}).encode(),
                 {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
    if st != 403:
        fail(f"ingest from {sid} with token {tok!r} expected 403, got {st}")
print(f"PASS [4]: lab-dept-mta is on the inventory (owner={entry['owner_unit']}); queue {r['queue_id']} and"
      f" auth/sender/relay rejections and the rate-limit alert reached the central monitor without message content;"
      " tokens not exposed.")
PY

echo "=== [5] Baseline: only the gateway publishes 127.0.0.1 ports; mta/monitor/sink sit on internal networks and cannot reach the internet; hardened, non-root ==="
python3 - <<'PY'
import json, os, subprocess, sys

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)

PROJECT = json.loads(subprocess.check_output(["docker", "compose", "config", "--format", "json"], text=True))["name"]

def inspect(svc):
    ids = subprocess.check_output(
        ["docker", "container", "ls", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}",
         "--filter", f"label=com.docker.compose.service={svc}"], text=True).split()
    if len(ids) != 1:
        fail(f"expected 1 running container for {svc}, found {len(ids)}")
    return json.loads(subprocess.check_output(["docker", "inspect", ids[0]], text=True))[0]

services = ("gateway", "mta", "monitor", "sink")
info = {svc: inspect(svc) for svc in services}

# ホスト公開：gateway の 2 つだけ、どちらも 127.0.0.1
want = {"2525/tcp": os.environ.get("LAB_PORT", "21060"), "8080/tcp": os.environ.get("LAB_MONITOR_PORT", "21061")}
gw_ports = {k: v for k, v in (info["gateway"]["NetworkSettings"]["Ports"] or {}).items() if v}
if set(gw_ports) != set(want):
    fail(f"gateway publishes unexpected ports: {gw_ports}")
for cport, hport in want.items():
    b = gw_ports[cport]
    if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != hport:
        fail(f"gateway {cport} is not bound strictly to 127.0.0.1:{hport}: {b}")
for svc in ("mta", "monitor", "sink"):
    if any(v for v in (info[svc]["NetworkSettings"]["Ports"] or {}).values()) or info[svc]["HostConfig"].get("PortBindings"):
        fail(f"{svc} has published host ports: {info[svc]['NetworkSettings']['Ports']}")

# mta・monitor・sink は internal のネットワークにだけ居る（インターネットへ出られない）
for svc in ("mta", "monitor", "sink"):
    nets = list((info[svc]["NetworkSettings"]["Networks"] or {}).keys())
    if not nets or info[svc]["HostConfig"].get("NetworkMode") == "host":
        fail(f"{svc} has no lab networks or uses host networking")
    for n in nets:
        internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", n], text=True))
        if internal is not True:
            fail(f"{svc} is attached to non-internal network {n}")

# 設定値だけでなく実際の通信でも、mta・monitor・sink からインターネット上のアドレスへ接続できないことを確かめる
EGRESS = (
    "import socket\n"
    "for host, port in ((\"1.1.1.1\", 443), (\"8.8.8.8\", 53), (\"9.9.9.9\", 443)):\n"
    "    try:\n"
    "        socket.create_connection((host, port), timeout=3).close()\n"
    "        print(f\"CONNECTED {host}:{port}\")\n"
    "    except OSError as e:\n"
    "        print(f\"blocked {host}:{port} {type(e).__name__}\")\n"
)
for svc in ("mta", "monitor", "sink"):
    p = subprocess.run(["docker", "compose", "exec", "-T", svc, "python3", "-c", EGRESS], capture_output=True, text=True)
    if p.returncode != 0 or "CONNECTED" in p.stdout or p.stdout.count("blocked") != 3:
        fail(f"{svc} egress check failed or reached the internet (rc={p.returncode}): {p.stdout.strip()} {p.stderr.strip()[-200:]}")

# 全サービスの強化設定と root 以外での実行
for svc in services:
    hc = info[svc]["HostConfig"]
    if "ALL" not in [c.upper() for c in (hc.get("CapDrop") or [])] or hc.get("CapAdd") or hc.get("Privileged"):
        fail(f"{svc} capabilities are not dropped: CapDrop={hc.get('CapDrop')} CapAdd={hc.get('CapAdd')} Privileged={hc.get('Privileged')}")
    if not any(o.replace("=", ":").strip().lower() in ("no-new-privileges", "no-new-privileges:true")
               for o in (hc.get("SecurityOpt") or [])):
        fail(f"{svc} is missing no-new-privileges: {hc.get('SecurityOpt')}")
    if hc.get("ReadonlyRootfs") is not True:
        fail(f"{svc} root filesystem is writable")
    if any(m.get("Type") == "bind" for m in info[svc].get("Mounts", [])):
        fail(f"{svc} has bind mounts: {info[svc].get('Mounts')}")
    p = subprocess.run(["docker", "compose", "exec", "-T", svc, "id", "-u"], capture_output=True, text=True)
    if p.returncode != 0 or not p.stdout.strip().isdigit() or p.stdout.strip() == "0":
        fail(f"{svc} runs as root or id failed (rc={p.returncode}, out={p.stdout.strip()!r})")
print("PASS [5]: only the gateway publishes ports (127.0.0.1); mta/monitor/sink are on internal networks only"
      " and cannot open TCP connections to internet addresses;"
      " all services drop capabilities, use no-new-privileges and a read-only rootfs, and run as non-root.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
