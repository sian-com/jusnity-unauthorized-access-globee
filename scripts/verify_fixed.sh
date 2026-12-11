#!/usr/bin/env bash
# solution ブランチの4層（経路遮断・設定露出/認証情報・機能停止/アクセス権限・ログイン状態解除）を別々に確かめる。
# 期待する HTTP 状態・本文・SQLSTATE を1件ずつ判定し、1件でも違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23880}"
OPS_PORT="${LAB_OPS_PORT:-23881}"
BASE_URL="http://127.0.0.1:${PORT}"
export PORT OPS_PORT BASE_URL

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export TMP_DIR

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-learning-portal" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-learning-portal (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
ops_ready_ok=0
for _ in $(seq 1 30); do
  if docker compose exec -T portal python3 -c 'import json, sys, urllib.request; d=json.loads(urllib.request.urlopen("http://ops:8000/ready", timeout=2).read()); sys.exit(0 if d.get("service")=="jusnity-lab-ops-console" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ops_ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ops_ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-ops-console (hardened-solution) did not become ready internally" >&2
  exit 1
fi

# 共通の補助関数（判定は if と sys.exit で行い、assert は使わない）
cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, socket, subprocess, sys, urllib.error, urllib.request

BASE_URL = os.environ["BASE_URL"]
PORT = os.environ["PORT"]
OPS_PORT = int(os.environ["OPS_PORT"])
PORTAL_ID = "jusnity-lab-learning-portal"
OPS_ID = "jusnity-lab-ops-console"
LEAKED_KEY = "demo_widget_client_0001"
CONTENT_KEY = "demo_content_sync_0002"
SEED_EMAILS = (
    "taro.yamada@example.invalid", "hanako.sato@example.invalid", "ichiro.suzuki@example.invalid",
    "misaki.takahashi@example.invalid", "ken.ito@example.invalid", "aya.watanabe@example.invalid",
)
ANN_TITLE = "サービス点検のお知らせ（デモ）"

PROBE = r'''
import json, sys, urllib.error, urllib.request
path, key = sys.argv[1], sys.argv[2]
req = urllib.request.Request("http://ops:8000" + path)
if key:
    req.add_header("X-Ops-Client-Key", key)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(json.dumps({"status": r.status, "body": r.read().decode("utf-8", "replace")}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "body": e.read().decode("utf-8", "replace")}))
except Exception as e:
    print(json.dumps({"status": -1, "body": type(e).__name__}))
'''

DB_PROBE = r'''
import json, os, sys, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    for label, sql in json.loads(sys.argv[1]):
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                rows = cur.fetchall() if cur.description else []
                cur.execute("ROLLBACK")
            out[label] = {"ok": True, "rows": [list(map(str, r)) for r in rows]}
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            out[label] = {"ok": False, "sqlstate": exc.sqlstate}
print(json.dumps(out))
'''


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def http(method, path, body=None, token=None, headers=None, base=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request((base or BASE_URL) + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def dc(*args, check=True):
    p = subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=120)
    if check and p.returncode != 0:
        fail(f"docker compose {' '.join(args[:3])} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p


def ops_call(path, key):
    p = dc("exec", "-T", "portal", "python3", "-c", PROBE, path, key)
    r = json.loads(p.stdout.strip())
    return r["status"], r["body"]


def psql(sql, check=True):
    return dc("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_study", "-t", "-A",
              "-v", "ON_ERROR_STOP=1", "-c", sql, check=check)


def db_probe(service, queries):
    p = dc("exec", "-T", service, "python3", "-c", DB_PROBE, json.dumps(queries))
    return json.loads(p.stdout.strip())


def has_account_data(text):
    return any(e in text for e in SEED_EMAILS) or "$2a$" in text
PY

echo "=== [1] Layer 1 (path): /ops/ is not forwarded, no direct port, ops is internal-only, services run as non-root ==="
python3 - <<'PY'
import json, os, socket, subprocess, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labcheck import *

st, body = http("GET", "/ready")
if st != 200 or json.loads(body).get("service") != PORTAL_ID:
    fail(f"gateway /ready positive control failed: {st}")

for path, key in (("/ops/ready", None), ("/ops/api/accounts/export", LEAKED_KEY),
                  ("/ops/api/accounts", CONTENT_KEY), ("/ops/api/announcements", CONTENT_KEY)):
    st, body = http("GET", path, headers={"X-Ops-Client-Key": key} if key else None)
    if st != 404 or OPS_ID in body or has_account_data(body):
        fail(f"gateway {path} expected 404 without ops data, got {st}")

s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", OPS_PORT))
    fail(f"something is listening on 127.0.0.1:{OPS_PORT} (ops direct port must be closed)")
except ConnectionRefusedError:
    pass
finally:
    s.close()

def cid(svc):
    c = dc("ps", "-q", svc).stdout.strip()
    if not c:
        fail(f"container for service {svc} not found")
    return c

def inspect(c, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, c], text=True))

for svc in ("ops", "portal", "db"):
    ports = inspect(cid(svc), "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        fail(f"{svc} has published host ports: {ports}")
gw_ports = inspect(cid("gateway"), "{{json .NetworkSettings.Ports}}") or {}
bound = {k: v for k, v in gw_ports.items() if v}
b8080 = bound.get("8080/tcp") or []
if set(bound) != {"8080/tcp"} or len(b8080) != 1 or b8080[0].get("HostIp") != "127.0.0.1" or b8080[0].get("HostPort") != PORT:
    fail(f"gateway port binding is not strictly 127.0.0.1:{PORT}: {gw_ports}")

ops_nets = inspect(cid("ops"), "{{json .NetworkSettings.Networks}}")
if not ops_nets:
    fail("ops has no networks")
for net in ops_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
    if internal != "true":
        fail(f"ops is attached to non-internal network {net}")

# 正の対照：gateway から portal へは届く（wget が使えること）。そのうえで ops へは届かない
p = dc("exec", "-T", "gateway", "wget", "-q", "-T", "3", "-O", "-", "http://portal:8000/ready", check=False)
if p.returncode != 0 or PORTAL_ID not in p.stdout:
    fail(f"positive control: gateway could not reach portal (rc={p.returncode})")
p = dc("exec", "-T", "gateway", "wget", "-q", "-T", "3", "-O", "-", "http://ops:8000/ready", check=False)
if p.returncode == 0 or OPS_ID in p.stdout:
    fail("gateway container can still reach ops:8000")

st, body = ops_call("/ready", "")
if st != 200 or json.loads(body).get("service") != OPS_ID:
    fail(f"positive control: portal could not reach ops internally ({st})")

for svc in ("portal", "ops"):
    uid = dc("exec", "-T", svc, "python3", "-c",
             'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])').stdout.strip()
    if not uid.isdigit() or uid == "0":
        fail(f"{svc} PID 1 runs as root or unknown uid ({uid!r})")

print("PASS [1]: gateway /ops/* -> 404 (4 paths), direct port refused, only gateway 127.0.0.1 bound, ops on internal network only,")
print("          gateway cannot reach ops while portal can, PID 1 of portal/ops is non-root.")
PY

echo "=== [2] Layer 2 (settings & credentials): public config holds no secrets, the leaked key is revoked ==="
python3 - <<'PY'
import json, os, re, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labcheck import *

st, body = http("GET", "/app-config.json")
if st != 200:
    fail(f"/app-config.json expected 200, got {st}")
cfg = json.loads(body)
if not isinstance(cfg, dict) or set(cfg) != {"app_name", "announcements_path"}:
    fail(f"/app-config.json unexpected keys: {list(cfg) if isinstance(cfg, dict) else type(cfg)}")
if LEAKED_KEY in body or CONTENT_KEY in body:
    fail("/app-config.json still contains a related-system client key")
secret_name = re.compile(r"(key|token|secret|passw|credential)", re.I)
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if secret_name.search(str(k)):
                fail(f"/app-config.json has a secret-like field: {k}")
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(cfg)

for label, key in (("leaked key", LEAKED_KEY), ("missing key", ""), ("bogus key", "demo_widget_client_9999")):
    st, body = ops_call("/api/announcements", key)
    if st != 401 or json.loads(body) != {"detail": "invalid_client"}:
        fail(f"{label} on ops /api/announcements expected 401 invalid_client, got {st} {body[:120]}")

st, body = ops_call("/api/announcements", CONTENT_KEY)
if st != 200 or len(json.loads(body).get("items") or []) != 2:
    fail(f"positive control: content_sync key should still read announcements, got {st}")

cnt = psql("SELECT count(*) FROM ops_api_clients WHERE key_sha256 = encode(sha256('demo_widget_client_0001'::bytea), 'hex');").stdout.strip()
if cnt != "0":
    fail(f"leaked key hash is still registered in ops_api_clients (count={cnt})")

print("PASS [2]: /app-config.json has only app_name/announcements_path, leaked/missing/bogus keys -> 401, content_sync still 200,")
print("          and the leaked key hash is no longer registered.")
PY

echo "=== [3] Layer 3 (function stop & access rights): account functions removed, narrow scopes, least-privilege DB roles ==="
python3 - <<'PY'
import json, os, secrets, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labcheck import *

for path in ("/api/accounts", "/api/accounts/export"):
    st, body = ops_call(path, CONTENT_KEY)
    if st != 404 or has_account_data(body):
        fail(f"ops {path} with content_sync key expected 404 (feature stopped), got {st}")

scopes = psql("SELECT coalesce(string_agg(client_name || '=' || scopes, ';' ORDER BY client_name), '') FROM ops_api_clients;").stdout.strip()
if scopes != "content_sync=announcements:read":
    fail(f"ops_api_clients scopes expected 'content_sync=announcements:read', got {scopes!r}")

p = psql("INSERT INTO ops_api_clients VALUES ('verify_wildcard', repeat('a', 64), '*');", check=False)
if p.returncode == 0 or "ops_api_clients_scopes_check" not in p.stderr:
    psql("DELETE FROM ops_api_clients WHERE client_name = 'verify_wildcard';", check=False)
    fail("a '*' scope could be registered in ops_api_clients (check constraint missing)")

tmp_key = "verify_" + secrets.token_hex(8)
psql(f"INSERT INTO ops_api_clients VALUES ('verify_tmp', encode(sha256('{tmp_key}'::bytea), 'hex'), 'other:read');")
try:
    st, body = ops_call("/api/announcements", tmp_key)
finally:
    psql("DELETE FROM ops_api_clients WHERE client_name = 'verify_tmp';")
if st != 403 or json.loads(body) != {"detail": "insufficient_scope"}:
    fail(f"client without announcements:read expected 403 insufficient_scope, got {st}")

ops = db_probe("ops", [
    ["sel_email", "SELECT email FROM lab_accounts LIMIT 1"],
    ["sel_hash", "SELECT password_hash FROM lab_accounts LIMIT 1"],
    ["upd_accounts", "UPDATE lab_accounts SET username = username WHERE account_id = -1"],
    ["sel_sessions", "SELECT token_sha256 FROM lab_sessions LIMIT 1"],
    ["ann_count", "SELECT count(*) FROM ops_announcements"],
])
if ops.get("is_super") is not False:
    fail("lab_ops is superuser")
for k in ("sel_email", "sel_hash", "upd_accounts", "sel_sessions"):
    if ops[k].get("ok") is not False or ops[k].get("sqlstate") != "42501":
        fail(f"lab_ops {k} expected 42501, got {ops[k]}")
if ops["ann_count"] != {"ok": True, "rows": [["2"]]}:
    fail(f"positive control: lab_ops should read ops_announcements, got {ops['ann_count']}")

portal = db_probe("portal", [
    ["sel_clients", "SELECT key_sha256 FROM ops_api_clients LIMIT 1"],
    ["sel_username", "SELECT username FROM lab_accounts LIMIT 1"],
    ["acct_count", "SELECT count(account_id) FROM lab_accounts WHERE account_id <= 6"],
])
if portal.get("is_super") is not False:
    fail("lab_portal is superuser")
for k in ("sel_clients", "sel_username"):
    if portal[k].get("ok") is not False or portal[k].get("sqlstate") != "42501":
        fail(f"lab_portal {k} expected 42501, got {portal[k]}")
if portal["acct_count"] != {"ok": True, "rows": [["6"]]}:
    fail(f"positive control: lab_portal should count accounts, got {portal['acct_count']}")

st, body = http("GET", "/api/announcements")
if st != 200 or ANN_TITLE not in body:
    fail(f"positive control: portal /api/announcements expected 200 with the demo title, got {st}")

print("PASS [3]: /api/accounts and /api/accounts/export -> 404, scopes = content_sync=announcements:read, '*' rejected by constraint,")
print("          scope enforcement -> 403, lab_ops denied 4 account/session operations (42501), lab_portal denied 2 (42501),")
print("          positive controls (ops announcements, portal account count, /api/announcements) OK.")
PY

echo "=== [4] Layer 4 (sessions): a password change ends every existing login of that user only ==="
python3 - <<'PY'
import json, os, sys, uuid
sys.path.insert(0, os.environ["TMP_DIR"])
from labcheck import *

def jcall(method, path, body=None, token=None):
    st, text = http(method, path, body=body, token=token)
    try:
        return st, json.loads(text or "{}")
    except ValueError:
        return st, {}

for tok in (None, "sess_bogus_token_value"):
    st, d = jcall("GET", "/api/me", token=tok)
    if st != 401 or d != {"detail": "authentication_required"}:
        fail(f"/api/me with token={tok!r} expected 401, got {st}")

suffix = uuid.uuid4().hex[:10]
u1, u2 = f"probe-{suffix}-a@example.invalid", f"probe-{suffix}-b@example.invalid"
p1, p2, p3 = f"LabProbe-{suffix}-1", f"LabProbe-{suffix}-2", f"LabProbe-{suffix}-3"
for email in (u1, u2):
    st, _ = jcall("POST", "/api/register", {"email": email, "password": p1})
    if st != 201:
        fail(f"register {email} returned {st}")

def login(email, pw):
    st, d = jcall("POST", "/api/login", {"email": email, "password": pw})
    return st, d.get("session_token")

(sa, tok_a), (sb, tok_b), (sc, tok_c) = login(u1, p1), login(u1, p1), login(u2, p1)
if (sa, sb, sc) != (200, 200, 200) or not (tok_a and tok_b and tok_c):
    fail(f"login returned {sa}/{sb}/{sc}")
for t in (tok_a, tok_b):
    st, d = jcall("GET", "/api/me", token=t)
    if st != 200 or d.get("email") != u1:
        fail(f"positive control: fresh session should be valid, got {st}")

st, d = jcall("POST", "/api/account/password", {"current_password": p3, "new_password": p2}, tok_b)
if st != 403 or d != {"detail": "current_password_mismatch"}:
    fail(f"password change with wrong current password expected 403, got {st}")
st, _ = jcall("GET", "/api/me", token=tok_a)
if st != 200:
    fail("a rejected password change must not end sessions")

st, d = jcall("POST", "/api/account/password", {"current_password": p1, "new_password": p2}, tok_b)
if st != 200 or d.get("status") != "password_changed" or d.get("revoked_sessions") != 2 or not d.get("session_token"):
    fail(f"password change expected 200 with revoked_sessions=2 and a new session, got {st} {d}")
tok_new = d["session_token"]

for label, t in (("other session A", tok_a), ("changing session B", tok_b)):
    st, _ = jcall("GET", "/api/me", token=t)
    if st != 401:
        fail(f"{label} expected 401 after the password change, got {st}")
st, d = jcall("GET", "/api/me", token=tok_new)
if st != 200 or d.get("email") != u1:
    fail(f"new session after the change expected 200, got {st}")
st, d = jcall("GET", "/api/me", token=tok_c)
if st != 200 or d.get("email") != u2:
    fail(f"another user's session must stay valid, got {st}")
st, _ = login(u1, p1)
if st != 401:
    fail(f"login with the old password expected 401, got {st}")
st, t = login(u1, p2)
if st != 200 or not t:
    fail(f"login with the new password expected 200, got {st}")

st, _ = jcall("POST", "/api/register", {"email": f"probe-{suffix}-long@example.invalid", "password": "A" * 73})
if st != 422:
    fail(f"password exceeding bcrypt 72-byte limit expected 422, got {st}")

import hashlib
tok_new_hash = hashlib.sha256(tok_new.encode("utf-8")).hexdigest()
psql(f"UPDATE lab_sessions SET expires_at = NOW() - INTERVAL '1 minute' WHERE token_sha256 = '{tok_new_hash}';")
st, _ = jcall("GET", "/api/me", token=tok_new)
if st != 401:
    fail(f"expired session expected 401, got {st}")

print("PASS [4]: unauthenticated/bogus -> 401, wrong current password -> 403 without side effects, change -> both old sessions 401,")
print("          new session 200, another user's session 200, old password 401, new password 200, >72B password 422, expired session 401.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
