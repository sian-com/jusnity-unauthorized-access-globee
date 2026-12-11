import hashlib
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-ops-console"
VARIANT = "vulnerable-main"

# 教材用に創作した「関連システム」役の運用・サポート用 API
app = FastAPI(title="Lab Ops Console", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate_client(conn: psycopg.Connection, client_key: Optional[str]) -> dict:
    if not client_key or len(client_key) > 256:
        raise HTTPException(status_code=401, detail="invalid_client")
    key_hash = hashlib.sha256(client_key.encode("utf-8")).hexdigest()
    row = conn.execute(
        "SELECT client_name, scopes FROM ops_api_clients WHERE key_sha256 = %s",
        (key_hash,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="invalid_client")
    return row


def require_scope(client: dict, scope: str) -> None:
    scopes = {s.strip() for s in client["scopes"].split(",") if s.strip()}
    # 設定の穴：クライアント設定に '*' が入っていると、どの機能でも通る
    if "*" in scopes or scope in scopes:
        return
    raise HTTPException(status_code=403, detail="insufficient_scope")


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM ops_announcements").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "announcements": cnt}


@app.get("/api/announcements")
def announcements(x_ops_client_key: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        client = authenticate_client(conn, x_ops_client_key)
        require_scope(client, "announcements:read")
        rows = conn.execute(
            "SELECT announcement_id, title, body FROM ops_announcements ORDER BY announcement_id"
        ).fetchall()
    return {"items": rows}


@app.get("/api/accounts")
def list_accounts(x_ops_client_key: Optional[str] = Header(default=None)):
    # サポート用のアカウント検索機能（メールアドレスとユーザー名を返す）
    with get_conn() as conn:
        client = authenticate_client(conn, x_ops_client_key)
        require_scope(client, "accounts:read")
        rows = conn.execute(
            "SELECT account_id, email, username FROM lab_accounts ORDER BY account_id"
        ).fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/api/accounts/export")
def export_accounts(x_ops_client_key: Optional[str] = Header(default=None)):
    # 運用用の書き出し機能：メールアドレス・ユーザー名・ハッシュ化パスワードをまとめて返す
    with get_conn() as conn:
        client = authenticate_client(conn, x_ops_client_key)
        require_scope(client, "accounts:export")
        rows = conn.execute(
            "SELECT account_id, email, username, password_hash FROM lab_accounts ORDER BY account_id"
        ).fetchall()
    return {"count": len(rows), "items": rows}
