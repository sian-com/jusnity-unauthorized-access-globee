-- 教材用の架空データベース初期化スクリプト（main：脆弱な構成）
-- 実在の人物・企業・学校・認証情報は一切含まない。パスワードは初期化のたびに乱数から bcrypt で作る。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_portal WITH LOGIN PASSWORD 'lab_portal_demo_pass';
CREATE ROLE lab_ops WITH LOGIN PASSWORD 'lab_ops_demo_pass';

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
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
-- 設定の穴：どちらのクライアントにも全権限 '*' が付いている。
--   widget       ：公開設定ファイル（/app-config.json）にキーが書かれたサポート用ウィジェット
--   content_sync ：ポータルがサーバー側でお知らせを読むためのクライアント
CREATE TABLE ops_api_clients (
    client_name TEXT PRIMARY KEY,
    key_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(key_sha256) = 64),
    scopes TEXT NOT NULL
);

INSERT INTO ops_api_clients (client_name, key_sha256, scopes) VALUES
    ('widget',       encode(sha256('demo_widget_client_0001'::bytea), 'hex'), '*'),
    ('content_sync', encode(sha256('demo_content_sync_0002'::bytea), 'hex'), '*');

-- 権限の穴：運用API用のロールが利用者アカウント（メールアドレス・ハッシュ化パスワード）を読み書きできる
GRANT SELECT ON ALL TABLES IN SCHEMA public TO lab_ops;
GRANT UPDATE ON lab_accounts TO lab_ops;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_portal;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO lab_portal;
