//! Axum + PostgreSQL + TOTP（Google Authenticator 互換）ログイン認証サンプル

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Form, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
    Json,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use qrcode::{render::svg, QrCode};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

mod models;

const COOKIE_NAME: &str = "sid";
/// 認証アプリに表示されるサービス名
const ISSUER: &str = "MyRustApp";
const TOTP_PERIOD: u64 = 30;
const MAX_OTP_ATTEMPTS: i32 = 5;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    cookie_secure: bool,
}

// ---------------------------------------------------------------------------
// エラー型
// ---------------------------------------------------------------------------

struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!("internal error: {:#}", self.0);
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
    }
}

type HandlerResult = Result<Response, AppError>;
// ---------- エラー型 ----------
struct HandleError(StatusCode, String);

impl HandleError {
    fn new(code: StatusCode, msg: &str) -> Self {
        Self(code, msg.to_string())
    }
}
impl IntoResponse for HandleError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
impl From<sqlx::Error> for HandleError {
    fn from(e: sqlx::Error) -> Self {
        //tracing::error!("db error: {e}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "内部エラー")
    }
}
type AppResult<T> = Result<T, HandleError>;

fn normalize_email(e: &str) -> String {
    e.trim().to_lowercase()
}
fn valid_email(e: &str) -> bool {
    e.len() <= 254 && e.contains('@') && !e.starts_with('@') && !e.ends_with('@') && !e.contains(' ')
}

// ---------------------------------------------------------------------------
// DB モデル
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow, Debug)]
struct User {
    id: Uuid,
    username: String,
    password_hash: String,
    totp_secret: String,
    totp_enabled: bool,
    last_totp_step: i64,
}
#[derive(sqlx::FromRow, Debug)]
struct SessionDbRow {
    id: Uuid,
}

#[derive(sqlx::FromRow, Debug)]
struct Session {
    id: String,
    user_id: Uuid,
    state: String,
}

async fn load_user_by_id(db: &PgPool, id: Uuid) -> anyhow::Result<User> {
    Ok(sqlx::query_as::<_, User>(
        "SELECT id, username, password_hash, totp_secret, totp_enabled, last_totp_step
         FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_one(db)
    .await?)
}

// ---------------------------------------------------------------------------
// セッション管理
// ---------------------------------------------------------------------------

fn random_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

async fn create_session(db: &PgPool, user_id: Uuid, state: &str) -> anyhow::Result<String> {
    let token = random_token();
    // OTP 待ちの途中状態は短め、完全ログインは 8 時間
    let ttl_minutes: i32 = if state == "authenticated" { 8 * 60 } else { 10 };
    sqlx::query(
        "INSERT INTO sessions (id, user_id, state, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(mins => $4))",
    )
    .bind(&token)
    .bind(user_id)
    .bind(state)
    .bind(ttl_minutes)
    .execute(db)
    .await?;
    Ok(token)
}

async fn current_session(db: &PgPool, jar: &CookieJar) -> anyhow::Result<Option<Session>> {
    let Some(c) = jar.get(COOKIE_NAME) else {
        return Ok(None);
    };
    Ok(sqlx::query_as::<_, Session>(
        "SELECT id, user_id, state FROM sessions WHERE id = $1 AND expires_at > now()",
    )
    .bind(c.value())
    .fetch_optional(db)
    .await?)
}

async fn delete_session(db: &PgPool, id: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

fn session_cookie(state: &AppState, token: String) -> Cookie<'static> {
    Cookie::build((COOKIE_NAME, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(state.cookie_secure)
        .build()
}

/// セッション状態を昇格させる。セッション固定化攻撃対策として ID を作り直す。
async fn rotate_session(
    state: &AppState,
    jar: CookieJar,
    old: &Session,
    new_state: &str,
) -> anyhow::Result<CookieJar> {
    delete_session(&state.db, &old.id).await?;
    let token = create_session(&state.db, old.user_id, new_state).await?;
    Ok(jar.add(session_cookie(state, token)))
}

/// OTP 試行回数をカウントし、上限を超えたらセッションを破棄する。
/// 戻り値: true = 試行可能 / false = 上限超過（セッション削除済み）
async fn register_otp_attempt(db: &PgPool, session: &Session) -> anyhow::Result<bool> {
    let (attempts,): (i32,) = sqlx::query_as(
        "UPDATE sessions SET otp_attempts = otp_attempts + 1 WHERE id = $1 RETURNING otp_attempts",
    )
    .bind(&session.id)
    .fetch_one(db)
    .await?;
    if attempts > MAX_OTP_ATTEMPTS {
        delete_session(db, &session.id).await?;
        return Ok(false);
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// パスワード / TOTP ヘルパー
// ---------------------------------------------------------------------------

async fn hash_password(password: String) -> anyhow::Result<String> {
    // Argon2 は CPU 負荷が高いのでブロッキングスレッドで実行
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("hash error: {e}"))
    })
    .await?
}

async fn verify_password(hash: String, password: String) -> anyhow::Result<bool> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash).map_err(|e| anyhow::anyhow!("bad hash: {e}"))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    })
    .await?
}

/// 160bit のランダムシークレットを Base32 文字列で返す
fn generate_secret_base32() -> String {
    match Secret::generate_secret().to_encoded() {
        Secret::Encoded(s) => s,
        Secret::Raw(_) => unreachable!("to_encoded always returns Encoded"),
    }
}

fn build_totp(secret_b32: &str, username: &str) -> anyhow::Result<TOTP> {
    let bytes = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("invalid secret: {e:?}"))?;
    Ok(TOTP::new(
        Algorithm::SHA1, // Google Authenticator 互換のため SHA1 / 6 桁 / 30 秒
        6,
        1,
        TOTP_PERIOD,
        bytes,
        Some(ISSUER.to_string()),
        username.to_string(),
    )?)
}

/// 入力コードを検証する。成功すれば一致したステップ番号を返す。
/// 前後 1 ステップ（±30 秒）の時計ずれを許容し、使用済みステップは拒否する。
fn match_totp_step(totp: &TOTP, code: &str, last_used_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let current = (now / TOTP_PERIOD) as i64;

    let mut matched = None;
    for step in [current - 1, current, current + 1] {
        if step < 0 {
            continue;
        }
        let expected = totp.generate(step as u64 * TOTP_PERIOD);
        // 定数時間比較（タイミング攻撃対策）。早期 return はしない。
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) && step > last_used_step {
            matched = Some(step);
        }
    }
    matched
}

/// コード検証 + 使用済みステップの原子的な更新（リプレイ防止）
async fn check_otp(db: &PgPool, user: &User, code: &str) -> anyhow::Result<bool> {
    let totp = build_totp(&user.totp_secret, &user.username)?;
    let Some(step) = match_totp_step(&totp, code, user.last_totp_step) else {
        return Ok(false);
    };
    let res = sqlx::query("UPDATE users SET last_totp_step = $1 WHERE id = $2 AND last_totp_step < $1")
        .bind(step)
        .bind(user.id)
        .execute(db)
        .await?;
    Ok(res.rows_affected() == 1)
}

/// otpauth:// URL を `qrcode` クレートで QR 化し、data URI (SVG) として返す
fn qr_data_uri(otpauth_url: &str) -> anyhow::Result<String> {
    let code = QrCode::new(otpauth_url.as_bytes())?;
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        STANDARD.encode(svg_str)
    ))
}

// ---------------------------------------------------------------------------
// HTML ヘルパー
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:0 16px;line-height:1.6}}
 input{{width:100%;padding:10px;margin:6px 0 14px;box-sizing:border-box;font-size:16px}}
 button{{padding:10px 18px;font-size:16px;cursor:pointer}}
 .err{{color:#b00020}} code{{background:#eee;padding:2px 6px;border-radius:4px;word-break:break-all}}
 img{{display:block;margin:12px auto}}
</style></head><body>{body}</body></html>"#,
        title = esc(title),
        body = body
    ))
}

fn err_html(msg: Option<&str>) -> String {
    msg.map(|m| format!(r#"<p class="err">{}</p>"#, esc(m)))
        .unwrap_or_default()
}

fn register_page(err: Option<&str>) -> Html<String> {
    page(
        "新規登録",
        &format!(
            r#"<h1>新規登録</h1>{}
<form method="post" action="/register">
 <label>ユーザー名（英数字 _ - . / 3〜32 文字）
  <input name="username" required autocomplete="username"></label>
 <label>パスワード（10 文字以上）
  <input type="password" name="password" required autocomplete="new-password"></label>
 <button>登録して 2 段階認証を設定</button>
</form>
<p><a href="/login">ログインはこちら</a></p>"#,
            err_html(err)
        ),
    )
}

fn login_page(err: Option<&str>) -> Html<String> {
    page(
        "ログイン",
        &format!(
            r#"<h1>ログイン</h1>{}
<form method="post" action="/login">
 <label>ユーザー名 <input name="username" required autocomplete="username"></label>
 <label>パスワード <input type="password" name="password" required autocomplete="current-password"></label>
 <button>次へ</button>
</form>
<p><a href="/register">新規登録</a></p>"#,
            err_html(err)
        ),
    )
}

fn otp_page(err: Option<&str>) -> Html<String> {
    page(
        "認証コード",
        &format!(
            r#"<h1>認証コードを入力</h1>{}
<p>認証アプリ（Google Authenticator 等）に表示されている 6 桁のコードを入力してください。</p>
<form method="post" action="/login/otp">
 <input name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6"
        autocomplete="one-time-code" autofocus required>
 <button>ログイン</button>
</form>"#,
            err_html(err)
        ),
    )
}

fn setup_page(user: &User, err: Option<&str>) -> anyhow::Result<Html<String>> {
    let totp = build_totp(&user.totp_secret, &user.username)?;
    let url = totp.get_url(); // otpauth://totp/MyRustApp:alice?secret=...&issuer=MyRustApp
    let qr = qr_data_uri(&url)?;
    Ok(page(
        "2 段階認証の設定",
        &format!(
            r#"<h1>2 段階認証の設定</h1>{err}
<ol>
 <li>スマートフォンで <b>Google Authenticator</b>（または Microsoft Authenticator / Authy 等）を開く</li>
 <li>「＋」→「QR コードをスキャン」で下の QR コードを読み取る</li>
 <li>表示された 6 桁コードを入力して有効化</li>
</ol>
<img src="{qr}" alt="TOTP QR code" width="240" height="240">
<p>QR を読み取れない場合は手動入力: <code>{secret}</code></p>
<form method="post" action="/setup-2fa">
 <input name="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6"
        autocomplete="one-time-code" required>
 <button>有効化</button>
</form>"#,
            err = err_html(err),
            qr = qr,
            secret = esc(&user.totp_secret),
        ),
    ))
}

// ---------------------------------------------------------------------------
// ハンドラ
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct OtpForm {
    code: String,
}

fn valid_username(u: &str) -> bool {
    (3..=32).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

async fn index(State(s): State<AppState>, jar: CookieJar) -> HandlerResult {
    let target = match current_session(&s.db, &jar).await? {
        Some(sess) if sess.state == "authenticated" => "/dashboard",
        _ => "/login",
    };
    Ok(Redirect::to(target).into_response())
}

// ----- 登録 -----

async fn register_get() -> Html<String> {
    register_page(None)
}

async fn user_setup_post(
    State(s): State<AppState>, Json(req): Json<models::SetupReq>
) -> AppResult<Json<Value>> {
    // uid , code
    println!("#req");
    println!("{:?}", &req);
    let user_id_str = String::from(&req.user_id);
    let mut uid_uuid = None;
    match Uuid::parse_str(&user_id_str) {
        Ok(id) => {
            println!("変換成功: {}", id);
            uid_uuid = Some(id);
        },
        Err(e) => eprintln!("変換エラー: {}", e),
    }    
    let mut sess =  Session{
        id: req.session_id,
        user_id: uid_uuid.expect("REASON"),
        state: req.state,
    };    
    println!("#sess");
    println!("{:?}", sess);
    if !register_otp_attempt(&s.db, &sess).await.unwrap() {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "erro, sessions data=NONE"));
    }
    println!("#load_user_by_id");
    let user = load_user_by_id(&s.db, sess.user_id).await.unwrap();
    println!("#user");
    println!("{:?}", user);
    if !check_otp(&s.db, &user, &req.code).await.unwrap() {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "コードが正しくありません。もう一度お試しください。"));
    }    
    let msg = json!({ "message": "ログインしました" });
    Ok(Json(msg))
}

async fn user_setup_start(
    State(s): State<AppState>, Json(req): Json<models::UserEmailReq>
) -> AppResult<Json<Value>> {
    println!("#req");
    println!("{:?}", &req);

    let uid = &req.user_id;
    //let bad = || AppError::new(StatusCode::UNAUTHORIZED, "メールアドレスまたはパスワードが違います");
    let user = load_user_by_id(&s.db, *uid).await.unwrap();
    println!("#user");
    println!("uid={}", &user.id);

    let totp = build_totp(&user.totp_secret, &user.username).unwrap();
    let url = totp.get_url(); // otpauth://totp/MyRustApp:alice?secret=...&issuer=MyRustApp
    let qr = qr_data_uri(&url).unwrap();

    let msg = json!({ "ret": 1 , "message": "" , "qr_b64": &qr});
    Ok(Json(msg))
}
async fn user_login_post(
    State(s): State<AppState>, 
    Json(req): Json<models::LoginReq>
) -> AppResult<Json<Value>> {
    println!("#user_login_post");
    println!("#req");
    println!("{:?}", &req);
    let email = normalize_email(&req.email);
    let bad = || HandleError::new(StatusCode::UNAUTHORIZED, "メールアドレスまたはパスワードが違います");

    if !valid_email(&email) {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "メールアドレスが不正です"));
    }
    if req.password.len() < 8 || req.password.len() > 128 {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "パスワードは 8〜128 文字にしてください"));
    }
    let user = sqlx::query_as::<_, User>(
        "SELECT id, username, password_hash, totp_secret, totp_enabled, last_totp_step
         FROM users WHERE username = $1",
    )
    .bind(&email)
    .fetch_optional(&s.db)
    .await?;
    println!("#user");
    println!("{:?}", &user);
    //println!("uid={}", &user.unwrap().id);
    let mut uuid_str : String = "".to_string();
    let mut uid_uuid = Uuid::new_v4();
    let ok = match &user {
        Some(u) => {
            let user_id = u.id.clone();
            uid_uuid = user_id.clone();
            uuid_str = user_id.to_string();
            println!("uuid_str={}", &uuid_str);
            let ok =  verify_password(u.password_hash.clone(), req.password).await.unwrap();
            ok
        },
        None => {
            // ユーザー存在有無をタイミングで推測されないよう、ダミーでハッシュ計算
            let _ = hash_password(req.password).await.unwrap();
            false
        }
    };
    println!("uid_uuid = {}", &uid_uuid);
    let (true, Some(user)) = (ok, user) else {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "ユーザー名またはパスワードが違います。"));
    };    
    //delete-session
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(&uid_uuid)
        .execute(&s.db)
        .await?;    
    let mut session_id : String = "".to_string();
    let next_state = if user.totp_enabled { "pending_otp" } else { "pending_setup" };
    println!("next_state = {}", &next_state);
    let token = create_session(&s.db, user.id, next_state).await.unwrap();    
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT id FROM sessions WHERE user_id = $1"
    )
    .bind(uid_uuid)
    .fetch_all(&s.db)
    .await?;    
    println!("#rows");
    println!("{:?}", &rows);    
    if rows.len() > 0 {
        println!("rows={:?}", &rows[0]);    
        session_id = <std::string::String as Clone>::clone(&rows[0]);
    }else{
        println!("error, sessions data=NONE"); 
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "error, sessions data=NONE"));
    }

    let msg = json!({ 
        "message": "ログインしました", "uid": &uuid_str, "session_id": &session_id, "token": &token
    });
    Ok(Json(msg))
}

async fn user_register(
    State(s): State<AppState>, 
    Json(req): Json<models::RegisterReq>
) -> AppResult<Json<Value>> {
    println!("#req");
    println!("{:?}", &req);
    let email = normalize_email(&req.email);
    if !valid_email(&email) {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "メールアドレスが不正です"));
    }
    if req.password.len() < 8 || req.password.len() > 128 {
        return Err(HandleError::new(StatusCode::BAD_REQUEST, "パスワードは 8〜128 文字にしてください"));
    }
    let hash = hash_password(req.password).await.unwrap();
    let secret = generate_secret_base32();

    let inserted = sqlx::query_as::<_, (Uuid,)>(
        "INSERT INTO users (username, password_hash, totp_secret)
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&req.email)
    .bind(&hash)
    .bind(&secret)
    .fetch_one(&s.db)
    .await;

    let (user_id,) = match inserted {
        Ok(row) => row,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(HandleError::new(StatusCode::BAD_REQUEST, "そのユーザー名は既に使われています。"));
        }
        Err(e) => return Err(e.into()),
    };
    println!("user_id{}", &user_id);
    //let token = create_session(&s.db, user_id, "pending_setup").await.unwrap();
    //let msg = json!({ "message": "OK , user add", "token": &token });
    let msg = json!({ "message": "OK , user add" });
    Ok(Json(msg))
}

async fn register_post(
    State(s): State<AppState>,
    jar: CookieJar,
    Form(f): Form<RegisterForm>,
) -> HandlerResult {
    if !valid_username(&f.username) {
        return Ok(register_page(Some("ユーザー名の形式が正しくありません。")).into_response());
    }
    if f.password.chars().count() < 10 {
        return Ok(register_page(Some("パスワードは 10 文字以上にしてください。")).into_response());
    }

    let hash = hash_password(f.password).await?;
    let secret = generate_secret_base32();

    let inserted = sqlx::query_as::<_, (Uuid,)>(
        "INSERT INTO users (username, password_hash, totp_secret)
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&f.username)
    .bind(&hash)
    .bind(&secret)
    .fetch_one(&s.db)
    .await;

    let (user_id,) = match inserted {
        Ok(row) => row,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Ok(register_page(Some("そのユーザー名は既に使われています。")).into_response());
        }
        Err(e) => return Err(e.into()),
    };

    let token = create_session(&s.db, user_id, "pending_setup").await?;
    Ok((jar.add(session_cookie(&s, token)), Redirect::to("/setup-2fa")).into_response())
}

// ----- 2FA セットアップ（QR 表示 & 有効化） -----

async fn setup_get(State(s): State<AppState>, jar: CookieJar) -> HandlerResult {
    let Some(sess) = current_session(&s.db, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if sess.state != "pending_setup" {
        return Ok(Redirect::to("/login").into_response());
    }
    let user = load_user_by_id(&s.db, sess.user_id).await?;
    Ok(setup_page(&user, None)?.into_response())
}

async fn setup_post(
    State(s): State<AppState>,
    jar: CookieJar,
    Form(f): Form<OtpForm>,
) -> HandlerResult {
    let Some(sess) = current_session(&s.db, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if sess.state != "pending_setup" {
        return Ok(Redirect::to("/login").into_response());
    }
    if !register_otp_attempt(&s.db, &sess).await? {
        return Ok(Redirect::to("/login").into_response());
    }
    let user = load_user_by_id(&s.db, sess.user_id).await?;

    if !check_otp(&s.db, &user, &f.code).await? {
        return Ok(setup_page(&user, Some("コードが正しくありません。もう一度お試しください。"))?
            .into_response());
    }

    sqlx::query("UPDATE users SET totp_enabled = TRUE WHERE id = $1")
        .bind(user.id)
        .execute(&s.db)
        .await?;

    let jar = rotate_session(&s, jar, &sess, "authenticated").await?;
    Ok((jar, Redirect::to("/dashboard")).into_response())
}

// ----- ログイン（パスワード） -----

async fn login_get() -> Html<String> {
    login_page(None)
}

async fn login_post(
    State(s): State<AppState>,
    jar: CookieJar,
    Form(f): Form<LoginForm>,
) -> HandlerResult {
    let user = sqlx::query_as::<_, User>(
        "SELECT id, username, password_hash, totp_secret, totp_enabled, last_totp_step
         FROM users WHERE username = $1",
    )
    .bind(&f.username)
    .fetch_optional(&s.db)
    .await?;

    let ok = match &user {
        Some(u) => verify_password(u.password_hash.clone(), f.password).await?,
        None => {
            // ユーザー存在有無をタイミングで推測されないよう、ダミーでハッシュ計算
            let _ = hash_password(f.password).await?;
            false
        }
    };

    let (true, Some(user)) = (ok, user) else {
        return Ok(login_page(Some("ユーザー名またはパスワードが違います。")).into_response());
    };

    let next_state = if user.totp_enabled { "pending_otp" } else { "pending_setup" };
    let next_url = if user.totp_enabled { "/login/otp" } else { "/setup-2fa" };

    let token = create_session(&s.db, user.id, next_state).await?;
    Ok((jar.add(session_cookie(&s, token)), Redirect::to(next_url)).into_response())
}

// ----- ログイン（OTP） -----

async fn otp_get(State(s): State<AppState>, jar: CookieJar) -> HandlerResult {
    match current_session(&s.db, &jar).await? {
        Some(sess) if sess.state == "pending_otp" => Ok(otp_page(None).into_response()),
        _ => Ok(Redirect::to("/login").into_response()),
    }
}

async fn otp_post(
    State(s): State<AppState>,
    jar: CookieJar,
    Form(f): Form<OtpForm>,
) -> HandlerResult {
    let Some(sess) = current_session(&s.db, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if sess.state != "pending_otp" {
        return Ok(Redirect::to("/login").into_response());
    }
    if !register_otp_attempt(&s.db, &sess).await? {
        return Ok(Redirect::to("/login").into_response());
    }

    let user = load_user_by_id(&s.db, sess.user_id).await?;
    if !check_otp(&s.db, &user, &f.code).await? {
        return Ok(otp_page(Some("コードが正しくありません。")).into_response());
    }

    let jar = rotate_session(&s, jar, &sess, "authenticated").await?;
    Ok((jar, Redirect::to("/dashboard")).into_response())
}

// ----- 認証済みページ / ログアウト -----

async fn dashboard(State(s): State<AppState>, jar: CookieJar) -> HandlerResult {
    let Some(sess) = current_session(&s.db, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if sess.state != "authenticated" {
        return Ok(Redirect::to("/login").into_response());
    }
    let user = load_user_by_id(&s.db, sess.user_id).await?;
    Ok(page(
        "ダッシュボード",
        &format!(
            r#"<h1>ようこそ、{}さん</h1>
<p>パスワードと OTP の両方で認証されました。</p>
<form method="post" action="/logout"><button>ログアウト</button></form>"#,
            esc(&user.username)
        ),
    )
    .into_response())
}

async fn logout(State(s): State<AppState>, jar: CookieJar) -> HandlerResult {
    if let Some(sess) = current_session(&s.db, &jar).await? {
        delete_session(&s.db, &sess.id).await?;
    }
    let removal = Cookie::build((COOKIE_NAME, "")).path("/").build();
    Ok((jar.remove(removal), Redirect::to("/login")).into_response())
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt::init();

    let database_url = std::env::var("DATABASE_URL")?;
    let cookie_secure = std::env::var("COOKIE_SECURE")
        .map(|v| v == "true")
        .unwrap_or(false);

    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&db).await?;

    let state = AppState { db, cookie_secure };

    let app = Router::new()
        .route("/", get(index))
        //.route("/register", get(register_get).post(register_post))
        //.route("/setup-2fa", get(setup_get).post(setup_post))
        //.route("/login", get(login_get).post(login_post))
        //.route("/login/otp", get(otp_get).post(otp_post))
        //.route("/dashboard", get(dashboard))
        //.route("/logout", post(logout))
        .route("/api/user_register", post(user_register))
        .route("/api/user_login_post", post(user_login_post))
        .route("/api/user_setup_start", post(user_setup_start))
        .route("/api/user_setup_post", post(user_setup_post))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    tracing::info!("listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await?;
    Ok(())
}
