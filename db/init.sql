-- 教材用の架空データベース初期化スクリプト（solution：漏れたキーの失効・クライアント権限の縮小・DBロールの最小権限）
-- 実在の人物・企業・学校・認証情報は一切含まない。パスワードは初期化のたびに乱数から bcrypt で作る。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_portal WITH LOGIN PASSWORD 'lab_portal_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE lab_ops WITH LOGIN PASSWORD 'lab_ops_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE lab_study FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_study TO lab_portal, lab_ops;
GRANT USAGE ON SCHEMA public TO lab_portal, lab_ops;

-- 利用者アカウント（学習ポータル側）
CREATE TABLE lab_accounts (
    account_id SERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    username TEXT,
    display_name TEXT NOT NULL,
    org_label TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO lab_accounts (email, password_hash, username, display_name, org_label) VALUES
    ('taro.yamada@example.invalid',     crypt(gen_random_uuid()::text, gen_salt('bf', 8)), 'lab_taro',   '山田 太郎', '個人利用（東京都サンプル区）'),
    ('hanako.sato@example.invalid',     crypt(gen_random_uuid()::text, gen_salt('bf', 8)), NULL,         '佐藤 花子', '個人利用（東京都サンプル区）'),
    ('ichiro.suzuki@example.invalid',   crypt(gen_random_uuid()::text, gen_salt('bf', 8)), NULL,         '鈴木 一郎', '東京都サンプル区立サンプル中学校（架空）'),
    ('misaki.takahashi@example.invalid', crypt(gen_random_uuid()::text, gen_salt('bf', 8)), 'lab_misaki', '高橋 美咲', '東京都サンプル区立サンプル中学校（架空）'),
    ('ken.ito@example.invalid',         crypt(gen_random_uuid()::text, gen_salt('bf', 8)), NULL,         '伊藤 健',   '架空教材株式会社（法人利用）'),
    ('aya.watanabe@example.invalid',    crypt(gen_random_uuid()::text, gen_salt('bf', 8)), NULL,         '渡辺 彩',   '架空教材株式会社（法人利用）');

-- ログイン状態（セッションはトークンの SHA-256 だけを保存する）
CREATE TABLE lab_sessions (
    session_id SERIAL PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '24 hours'
);

-- 関連システム（運用API）のお知らせ
CREATE TABLE ops_announcements (
    announcement_id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL
);

INSERT INTO ops_announcements (announcement_id, title, body) VALUES
    (1, 'サービス点検のお知らせ（デモ）', '教材用の架空のお知らせです。点検中は一部機能を停止します。'),
    (2, '学習記録の表示改善（デモ）', '教材用の架空のお知らせです。');

-- 関連システムの API クライアント設定（キーは SHA-256 だけを保存する）
-- 認証情報の変更：公開設定ファイルに書かれていた widget のキーは登録しない（失効）。
-- アクセス権限の見直し：残す content_sync はお知らせの読み取りだけ。'*' は使わない。
CREATE TABLE ops_api_clients (
    client_name TEXT PRIMARY KEY,
    key_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(key_sha256) = 64),
    scopes TEXT NOT NULL CHECK (scopes !~ '\*')
);

INSERT INTO ops_api_clients (client_name, key_sha256, scopes) VALUES
    ('content_sync', encode(sha256('demo_content_sync_0002'::bytea), 'hex'), 'announcements:read');

-- 最小権限：運用API用ロール lab_ops は、お知らせとクライアント設定（必要な列）だけを読める。
-- 利用者アカウント表・セッション表には一切の権限を付けない。
GRANT SELECT ON ops_announcements TO lab_ops;
GRANT SELECT (client_name, key_sha256, scopes) ON ops_api_clients TO lab_ops;

-- 学習ポータル用ロール lab_portal は、利用者アカウントとセッションに必要な操作だけ。
-- 関連システム側の表（お知らせ・クライアント設定）には権限を付けない。
GRANT SELECT (account_id, email, password_hash), INSERT (email, password_hash, display_name) ON lab_accounts TO lab_portal;
GRANT UPDATE (password_hash) ON lab_accounts TO lab_portal;
GRANT SELECT, INSERT, DELETE ON lab_sessions TO lab_portal;
GRANT USAGE ON SEQUENCE lab_accounts_account_id_seq, lab_sessions_session_id_seq TO lab_portal;
