CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        TEXT        NOT NULL UNIQUE,
    password_hash   TEXT        NOT NULL,
    -- Base32 の TOTP 共有シークレット（本番ではアプリ側で暗号化して保存推奨）
    totp_secret     TEXT        NOT NULL,
    totp_enabled    BOOLEAN     NOT NULL DEFAULT FALSE,
    -- 最後に使用された 30 秒ステップ番号（コード使い回し＝リプレイ攻撃の防止）
    last_totp_step  BIGINT      NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id            TEXT        PRIMARY KEY,
    user_id       UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- pending_setup : 登録直後。TOTP 未設定
    -- pending_otp   : パスワード認証済み。OTP 待ち
    -- authenticated : 完全ログイン
    state         TEXT        NOT NULL,
    otp_attempts  INT         NOT NULL DEFAULT 0,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_idx ON sessions(user_id);
