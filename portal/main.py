import hashlib
import json
import os
import pathlib
import secrets
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
OPS_BASE_URL = os.environ.get("OPS_BASE_URL", "http://ops:8000")
OPS_CONTENT_KEY = os.environ.get("OPS_CONTENT_KEY", "")
CONFIG_PATH = pathlib.Path(__file__).with_name("public_config.json")

SERVICE_ID = "jusnity-lab-learning-portal"
VARIANT = "hardened-solution"

app = FastAPI(title="Lab Study Portal", docs_url=None, redoc_url=None, openapi_url=None)


class RegisterIn(BaseModel):
    email: str
    password: str
    display_name: str = "架空 学習者"


class LoginIn(BaseModel):
    email: str
    password: str


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def issue_session(conn: psycopg.Connection, account_id: int) -> str:
    token = "sess_" + secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO lab_sessions (token_sha256, account_id) VALUES (%s, %s)",
        (sha256_hex(token), account_id),
    )
    return token


def current_account(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 256:
        raise HTTPException(status_code=401, detail="authentication_required")
    row = conn.execute(
        """
        SELECT a.account_id, a.email
        FROM lab_sessions s
        JOIN lab_accounts a ON a.account_id = s.account_id
        WHERE s.token_sha256 = %s
          AND s.expires_at > NOW()
        """,
        (sha256_hex(token),),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


def validate_password(password: str) -> None:
    # pgcrypto の bcrypt (bf) は 72 バイト超を切り詰めるため、上限を 72 バイトに揃える
    if len(password) < 10 or len(password.encode("utf-8")) > 72:
        raise HTTPException(status_code=422, detail="password_length_10_chars_to_72_bytes")


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM lab_accounts").fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": cnt}


@app.get("/app-config.json")
def app_config():
    # 公開設定ファイルには表示に必要な値だけを置く（キー・トークンなどの秘密は置かない）
    return JSONResponse(json.loads(CONFIG_PATH.read_text(encoding="utf-8")))


@app.get("/api/announcements")
def announcements():
    req = urllib.request.Request(f"{OPS_BASE_URL}/api/announcements")
    req.add_header("X-Ops-Client-Key", OPS_CONTENT_KEY)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError):
        raise HTTPException(status_code=502, detail="upstream_unavailable")
    return {"items": data.get("items", [])}


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    email = body.email.strip().lower()
    if "@" not in email or len(email) > 254:
        raise HTTPException(status_code=422, detail="invalid_email")
    validate_password(body.password)
    try:
        with get_conn() as conn:
            row = conn.execute(
                """
                INSERT INTO lab_accounts (email, password_hash, display_name)
                VALUES (%s, crypt(%s, gen_salt('bf', 8)), %s)
                RETURNING account_id
                """,
                (email, body.password, body.display_name[:60]),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="email_already_registered")
    return {"account_id": row["account_id"]}


@app.post("/api/login")
def login(body: LoginIn):
    if len(body.password.encode("utf-8")) > 72:
        raise HTTPException(status_code=401, detail="invalid_credentials")
    with get_conn() as conn:
        row = conn.execute(
            "SELECT account_id FROM lab_accounts WHERE email = %s AND password_hash = crypt(%s, password_hash)",
            (body.email.strip().lower(), body.password),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = issue_session(conn, row["account_id"])
    return {"session_token": token}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        acct = current_account(conn, authorization)
    return {"account_id": acct["account_id"], "email": acct["email"]}


@app.post("/api/account/password")
def change_password(body: PasswordChangeIn, authorization: Optional[str] = Header(default=None)):
    # ログイン状態の解除：パスワードを変えたら、その利用者の既存セッションをすべて失効させ、
    # 変更した本人には新しいセッションを発行し直す（同じトランザクション内で行う）
    with get_conn() as conn:
        acct = current_account(conn, authorization)
        ok = conn.execute(
            "SELECT 1 FROM lab_accounts WHERE account_id = %s AND password_hash = crypt(%s, password_hash)",
            (acct["account_id"], body.current_password),
        ).fetchone()
        if not ok:
            raise HTTPException(status_code=403, detail="current_password_mismatch")
        validate_password(body.new_password)
        conn.execute(
            "UPDATE lab_accounts SET password_hash = crypt(%s, gen_salt('bf', 8)) WHERE account_id = %s",
            (body.new_password, acct["account_id"]),
        )
        revoked = conn.execute(
            "DELETE FROM lab_sessions WHERE account_id = %s",
            (acct["account_id"],),
        ).rowcount
        token = issue_session(conn, acct["account_id"])
    return {"status": "password_changed", "revoked_sessions": revoked, "session_token": token}
