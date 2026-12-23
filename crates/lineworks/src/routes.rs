//! 口は 9 つ (9 つ目の本番デプロイの確認 `GET /api/lineworks/deploy-check` は [`crate::deploy_check`])。どれも認証は持たない (入口は auth-worker からの Service Binding だけ。wrangler.toml と scripts/check-exposure.sh)。
//!
//! ## `POST /api/internal/lineworks/send` (rust-alc-api の `alc-notify::lineworks_channels::send_text_internal` と同じ契約)
//!
//! - body: `{"channel_id": "<lineworks_channels.id>"}` か `{"recipient_id": "<notify_recipients.id>"}` のどちらか一方と `"text"`
//!   (キー無しと `null` は同じ「未指定」)。読めない body は axum の `Json` の既定の拒否 (rust と同じ)
//! - 応答: 成功は 200 `{"ok":true}`。失敗の status・`error`・`message` の語は rust と同じ
//!   (下の表は README)。502 の `message` だけは、上流の応答の本文を載せず、status と LINE WORKS のエラーの code まで
//! - tenant のヘッダーは見ない (tenant は宛先の行から引く。rust と同じ)
//!
//! ## `POST /api/internal/lineworks/token`
//!
//! auth-worker が LINE WORKS の API を自分で叩くための access token を出す (リッチメニューと MCP の `lineworks_get`。
//! Client Secret と Private Key を auth-worker へ渡さないため)。
//! - tenant は auth-worker が付ける `X-Tenant-ID` (無い・UUID でない → 401。`alc_core_wasm::require_tenant_header`)
//! - body: `{"bot_config_id": "<bot_configs.id>", "scope": "<scope>"}`。scope は [`ALLOWED_SCOPES`] だけ (ほかは 400 `scope_not_allowed`)
//! - その tenant の bot_configs の行だけを読む (別 tenant の id は 404 `bot_config_not_found`)
//! - 応答: 200 `{"access_token": "...", "expires_at": <UNIX 秒>, "bot_id": "..."}`。**Client Secret と Private Key は応答に入れない**
//!
//! ## `POST /api/internal/lineworks/messages` (Refs ippoan/rust-alc-api#747)
//!
//! notify / trouble の worker が、tenant を指定して LINE WORKS の id へ直接送る (Service Binding 専用。auth-worker の
//! alc-internal-proxy には出さない)。
//! - tenant は `X-Tenant-ID` (token の口と同じ layer。無い・UUID でない → 401)
//! - body: `{"bot_config_id": "<bot_configs.id>"?, "to": {"user_id": "…"} | {"channel_id": "…"},
//!   "content": {"type": "text", "text": "…"} | {"type": "image", "original_url": "https://…", "preview_url": "https://…"}
//!            | {"type": "image_data", "content_type": "image/png" | "image/jpeg" | "image/webp" | "image/gif", "data_base64": "…", "file_name": "1.png"}}`。
//!   `to` の id は LINE WORKS 側の id (lineworks_channels の行 id ではない)。読めない body は axum の `Json` の既定の拒否
//! - `image_data` は LINE WORKS へ添付として上げてから送る (公開の URL を作らない。Refs ippoan/alc-app#1182)。デコード後
//!   [`IMAGE_DATA_LIMIT`] まで (超えたら 400 `image_too_large`)。base64 が読めない・`file_name` が空か 100 文字超か
//!   `" \ /`・制御文字を含む → 400 `image_data_invalid`
//! - bot: `bot_config_id` があればその tenant のその行 (provider・enabled は見ない。送信の口の channel 宛と同じ)、
//!   無ければ tenant の有効な LINE WORKS の bot のうち名前の順で最初 (rust の trouble・notify の `resolve_lineworks_config` と同じ)。
//!   どちらも無ければ 404 `bot_config_not_found` (別 tenant の id も RLS と `WHERE tenant_id` で見えず 404)
//! - 応答: 成功は 204 (本文なし)。失敗の語は送信の口と同じ (502 の `message` は status と LINE WORKS のエラーの code まで)
//!
//! ## `POST /api/internal/lineworks/channels` (Refs ippoan/alc-app#1182)
//!
//! bot がトークルーム (グループ) を作る (`POST …/bots/{bot_id}/channels`、scope `bot`)。alc-notify が不具合の報告の
//! 「alc報告 <報告者名>」グループを作るときに呼ぶ (Service Binding 専用)。
//! - tenant と bot は messages の口と同じ (`X-Tenant-ID`・`bot_config_id` が無ければ既定の bot・無ければ 404)
//! - body: `{"bot_config_id": "<bot_configs.id>"?, "members": ["<LINE WORKS の user id>", …], "title": "…"}`。
//!   members は 1〜100 件で各 id は messages の `to` と同じ検査 (違反は 400 `members_invalid`)、title は 1〜100 文字で
//!   空白だけ・制御文字を断る (400 `title_invalid`)
//! - 応答: 200 `{"channel_id": "…", "bot_config_id": "<作るのに使った bot_configs.id>"}` (alc-notify が報告者ごとに保存する)。失敗の語は messages の口と同じ (title・members・token は応答とログに出さない)
//!
//! ## `GET /api/internal/lineworks/users[?bot_config_id=]` (Refs ippoan/rust-alc-api#747)
//!
//! 組織のメンバーの一覧 (rust の `alc-notify::clients::lineworks::list_org_users`。scope `directory.read`、cursor で全ページ)。
//! notify の `GET /notify/lineworks/users` と trouble の `GET /trouble/lineworks/members` が呼ぶ (Service Binding 専用)。
//! - tenant と bot は messages の口と同じ (`X-Tenant-ID`・`bot_config_id` が無ければ既定の bot・無ければ 404)
//! - 応答: 200 `[{"user_id": "…", "user_name": "姓 名" | null, "email": "…" | null}]` (rust の `LineworksMember`)
//! - LINE WORKS が権限で断った (403) → 403 `{"error": "missing_scope", "scope": "directory.read", "message": …}`
//!   (rust の notify の口と同じ)。ほかの失敗は 502 `upstream_error`
//!
//! ## `GET /api/internal/lineworks/contacts` (Refs ippoan/alc-app#1250)
//!
//! 社員アプリの連絡先 (Service Binding 専用。auth-worker の `/device/phone-contacts` が、登録済みの携帯の署名を確かめた
//! 後にだけ呼ぶ)。**メンバーの携帯の番号を返すのはこの口だけ** (会社の全員を登録済みの携帯に見せると、オーナーが決めた)
//! - tenant は users の口と同じ。bot はいつも既定のもの
//! - 応答: 200 `[{"name": "姓 名", "kana": "セイ メイ" | null, "login_id": "<email>" | null, "phones": ["090…"]}]` 五十音順
//!   (フリガナの無い人は後ろ)。名前の無いメンバー
//!   (外部の連携用のアカウントなど) は出さない。失敗は users の口と同じ
//!
//! ## `POST /api/internal/lineworks/users/by-phone`
//!
//! 電話番号からメンバーを引く (Service Binding 専用。alc-tenko が、携帯への着信がどの社員からかを決めるときに呼ぶ)。
//! - tenant と bot は users の口と同じ (bot はいつも既定のもの)。body: `{"numbers": ["…"]}`
//! - 応答: 200 `{"users": [{"number": "<送られたまま>", "user_id": "…", "name": "姓 名" | null}], "shared": ["<送られたまま>"]}`。`users` は携帯の番号
//!   ([`crate::client::mobile`]) で、持ち主が 1 人に決まるものだけ。`shared` は持ち主が 2 人以上居る番号 (誰かは返さない。名前も返さない)。
//!   **メンバーの番号の一覧は返さない**
//! - body に `"search": "<番号の一部>"` が在れば、携帯の番号にその数字を含むメンバーの id も返す (`"found": ["<user_id>", …]`。
//!   4 桁未満は空。管理画面が電話番号から人を探すのに使う)
//! - 失敗は users の口と同じ
//!
//! ## `GET /api/internal/lineworks/login-activity?days=N[&bot_config_id=]` (Refs ippoan/rust-alc-api#747)
//!
//! ログイン状況 (rust の `alc-notify::lineworks_login_activity::get_login_activity` の計算全体。集計は [`crate::activity`])。
//! - `days` は既定 3 (負は 0)。tenant と bot は users の口と同じ
//! - 応答: 200 で 1 人 1 行の配列 (rust と同じ JSON・並び)
//! - メンバーの一覧の失敗は users の口と同じ (`missing_scope` の scope は `directory.read`)。auth の監査ログの失敗は
//!   403 `missing_scope` (`audit.read`) / 502 `upstream_error`、CSV の見出しが読めない → 502 `csv_columns_not_recognized`
//!   (`message` は固定の語。rust と違い見出しの中身は載せない)。message の監査ログと掲示板は best-effort
//!
//! ## `GET /api/internal/lineworks/channel-info?channel_id=…[&bot_config_id=]`
//!
//! トークルームの名前 (`GET …/bots/{bot_id}/channels/{channel_id}`、scope `bot`)。alc-notify が bot の招待のイベント
//! (名前を持たない) でトークルームを足すときに呼ぶ (Service Binding 専用)。
//! - tenant と bot は users の口と同じ (`bot_config_id` はそのトークルームに居る bot)
//! - 応答: 200 `{"title": "…"}` (名前が無ければ `null`)。`channel_id` が無い・空は 400 `channel_id_required`
//! - LINE WORKS が権限で断った → 403 `missing_scope` (`bot`)、ほかは 502 `upstream_error`
//!
//! ログに出すのは固定の語・段の名前・DB のエラーの kind・HTTP の status まで (行 id・本文・token・secret を出さない)。

use std::sync::Arc;

use alc_core_wasm::api_error::{bad_request, internal_error_msg, not_found, ApiError};
use alc_core_wasm::{require_tenant_header, TenantId};
use alc_worker_crypto::secret::decrypt_secret;
use alc_worker_db::{kind, PgClient};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{middleware, Extension, Json, Router};
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::activity::{self, ActivityCache, ActivityError, LoginActivityEntry, DEFAULT_DAYS};
use crate::client::{
    mobile, Client, Content, Credentials, Destination, Endpoints, Http, ImageFile, LineworksMember,
    SendError, TokenCache, ALLOWED_SCOPES, AUDIT_SCOPE, DIRECTORY_SCOPE, SEND_SCOPE,
};
use crate::deploy_check::{self, DeployCheck, DEPLOY_CHECK_PATH};
use crate::pg::{self, BotConfigRow, RecipientRow};

pub const SEND_PATH: &str = "/api/internal/lineworks/send";
pub const TOKEN_PATH: &str = "/api/internal/lineworks/token";
pub const MESSAGES_PATH: &str = "/api/internal/lineworks/messages";
pub const USERS_PATH: &str = "/api/internal/lineworks/users";
pub const USERS_BY_PHONE_PATH: &str = "/api/internal/lineworks/users/by-phone";
pub const CONTACTS_PATH: &str = "/api/internal/lineworks/contacts";
pub const LOGIN_ACTIVITY_PATH: &str = "/api/internal/lineworks/login-activity";
pub const CHANNEL_INFO_PATH: &str = "/api/internal/lineworks/channel-info";
pub const CHANNELS_PATH: &str = "/api/internal/lineworks/channels";

/// image_data のデコード後の上限 (10 MiB)
pub const IMAGE_DATA_LIMIT: usize = 10 * 1024 * 1024;
/// messages の口の body の上限 (axum の `Json` の既定 2 MB では image_data が入らない。10 MiB の base64 ≈ 14 MB + 余裕)
pub const MESSAGES_BODY_LIMIT: usize = 16 * 1024 * 1024;
/// トークルームの members の上限・title と file_name の文字数の上限
pub const CHANNEL_MEMBERS_MAX: usize = 100;
pub const NAME_MAX_CHARS: usize = 100;

/// Secrets Store の秘密値 (`SSO_ENCRYPTION_KEY`・`LINEWORKS_PRIVATE_KEY`) を引く口 (worker 本体の `src/lib.rs` が見る。
/// ほかの path では Secrets Store を読まず、[`SendState`] の `sso_key`・`private_key` は `None`)。
/// `sso_key`・`private_key` を使う口を足したらここにも足す (Bot 設定の保存は暗号化に `sso_key` を使う)
pub const SECRET_PATHS: [&str; 11] = [
    SEND_PATH,
    DEPLOY_CHECK_PATH,
    TOKEN_PATH,
    MESSAGES_PATH,
    USERS_PATH,
    USERS_BY_PHONE_PATH,
    CONTACTS_PATH,
    LOGIN_ACTIVITY_PATH,
    CHANNEL_INFO_PATH,
    CHANNELS_PATH,
    crate::bot_admin::BOT_CONFIGS_PATH,
];

pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;
pub type Now = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Clone)]
pub struct SendState {
    pub pg: Arc<Mutex<PgClient>>,
    pub http: Arc<dyn Http>,
    pub endpoints: Arc<Endpoints>,
    pub cache: Arc<TokenCache>,
    /// ログイン状況の合成の結果 (isolate の中で使い回す)
    pub activity: Arc<ActivityCache>,
    /// 今の UNIX 秒
    pub now: Now,
    /// `SSO_ENCRYPTION_KEY` (Secrets Store)。取れなければ `None`
    pub sso_key: Option<Arc<str>>,
    /// `LINEWORKS_PRIVATE_KEY` (Secrets Store、PEM)。取れなければ `None`
    pub private_key: Option<Arc<str>>,
    pub log: LogSink,
    /// 本番デプロイの確認の口の材料 (版・送り先・送った記録)
    pub deploy: DeployCheck,
}

/// 送信の口は tenant のヘッダーを見ない。デプロイの確認の口は tenant の layer を掛けず自分で読む (無ければ 401 ではなく `no_user`)。
/// ほかの口にだけ tenant の layer を掛ける
pub fn router() -> Router<SendState> {
    let tenant = Router::new()
        .route(TOKEN_PATH, post(issue_token))
        .route(
            MESSAGES_PATH,
            post(send_message).layer(DefaultBodyLimit::max(MESSAGES_BODY_LIMIT)),
        )
        .route(USERS_PATH, get(list_users))
        .route(USERS_BY_PHONE_PATH, post(users_by_phone))
        .route(CONTACTS_PATH, get(contacts))
        .route(LOGIN_ACTIVITY_PATH, get(login_activity))
        .route(CHANNEL_INFO_PATH, get(channel_info))
        .route(CHANNELS_PATH, post(create_channel))
        .route_layer(middleware::from_fn(require_tenant_header));
    Router::new()
        .route(SEND_PATH, post(send_text))
        .route(DEPLOY_CHECK_PATH, get(deploy_check::deploy_check))
        .merge(tenant)
        .merge(crate::bot_admin::bot_admin_router())
}

#[derive(Debug, Deserialize)]
pub struct SendBody {
    #[serde(default)]
    pub channel_id: Option<Uuid>,
    #[serde(default)]
    pub recipient_id: Option<Uuid>,
    /// recipient 宛のときだけ使う bot (`bot_configs.id`)。無ければ tenant の名前順の最初。channel 宛との併用は 400
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
    pub text: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Channel(Uuid),
    Recipient(Uuid),
}

/// 宛先の 2 択 (rust の `resolve_send_target` と同じ語)
pub fn resolve_target(
    channel_id: Option<Uuid>,
    recipient_id: Option<Uuid>,
) -> Result<Target, ApiError> {
    match (channel_id, recipient_id) {
        (Some(c), None) => Ok(Target::Channel(c)),
        (None, Some(r)) => Ok(Target::Recipient(r)),
        (Some(_), Some(_)) => Err(bad_request(
            "target_ambiguous",
            "specify exactly one of channel_id / recipient_id",
        )),
        (None, None) => Err(bad_request(
            "target_required",
            "channel_id or recipient_id is required",
        )),
    }
}

/// `bot_config_id` は recipient 宛のときだけ (channel 宛は channel 行の bot で決まる)
pub fn check_bot_selection(target: &Target, bot_config_id: Option<Uuid>) -> Result<(), ApiError> {
    match (target, bot_config_id) {
        (Target::Channel(_), Some(_)) => Err(bad_request(
            "bot_config_not_allowed",
            "bot_config_id is only for recipient_id",
        )),
        _ => Ok(()),
    }
}

#[derive(Debug, Deserialize)]
pub struct TokenBody {
    pub bot_config_id: Uuid,
    pub scope: String,
}

#[derive(Debug, Deserialize)]
pub struct UsersQuery {
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ByPhoneBody {
    #[serde(default)]
    pub numbers: Vec<String>,
    #[serde(default)]
    pub search: Option<String>,
}

/// 探せる最短の桁数 (短いと大勢が当たる)
const SEARCH_MIN_DIGITS: usize = 4;

/// 探す数字。携帯の番号の形ならそろえ、そうでなければ数字だけにする。短ければ `None`
fn search_digits(s: &str) -> Option<String> {
    let digits = mobile(s).unwrap_or_else(|| s.chars().filter(char::is_ascii_digit).collect());
    (digits.len() >= SEARCH_MIN_DIGITS).then_some(digits)
}

/// 番号 (送られたまま) ごとの持ち主と、持ち主が 2 人以上居る番号。携帯の番号でない・持ち主が居ない番号はどちらにも出さない
fn owners(
    numbers: Vec<String>,
    members: &[LineworksMember],
) -> (Vec<serde_json::Value>, Vec<String>) {
    let (mut users, mut shared) = (Vec::new(), Vec::new());
    for number in numbers {
        let key = mobile(&number);
        let mut same = members
            .iter()
            .filter(|m| key.as_ref().is_some_and(|k| m.mobiles.contains(k)));
        match (same.next(), same.next()) {
            (Some(m), None) => users.push(serde_json::json!({
                "number": number, "user_id": m.user_id, "name": m.user_name
            })),
            (Some(_), Some(_)) => shared.push(number),
            _ => {}
        }
    }
    (users, shared)
}

#[derive(Debug, Deserialize)]
pub struct ChannelInfoQuery {
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ChannelsBody {
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
    pub members: Vec<String>,
    pub title: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginActivityQuery {
    #[serde(default = "default_days")]
    pub days: i64,
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
}

fn default_days() -> i64 {
    DEFAULT_DAYS
}

#[derive(Debug, Deserialize)]
pub struct MessagesBody {
    #[serde(default)]
    pub bot_config_id: Option<Uuid>,
    pub to: To,
    pub content: MessageContent,
}

/// 送り先 (LINE WORKS 側の id)。どちらか一方だけ (両方・ほかのキーは読めない body)
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
pub enum To {
    User { user_id: String },
    Channel { channel_id: String },
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MessageContent {
    Text {
        text: String,
    },
    Image {
        original_url: String,
        preview_url: String,
    },
    ImageData {
        content_type: ImageType,
        data_base64: String,
        file_name: String,
    },
}

/// image_data の形式 (ほかは読めない body)
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum ImageType {
    #[serde(rename = "image/png")]
    Png,
    #[serde(rename = "image/jpeg")]
    Jpeg,
    #[serde(rename = "image/webp")]
    Webp,
    #[serde(rename = "image/gif")]
    Gif,
}

impl ImageType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }
}

/// 送る中身 (URL・text はそのまま、画像のバイト列はデコード済み)
#[derive(Debug, PartialEq, Eq)]
pub enum Outgoing<'a> {
    Content(Content<'a>),
    ImageFile(ImageFile),
}

/// LINE WORKS の id として path に入れてよいか (空と path を崩す文字 `/ ? # %`・空白・制御文字を断る)
pub fn valid_id(id: &str) -> bool {
    let bad = |c: char| matches!(c, '/' | '?' | '#' | '%') || c.is_whitespace() || c.is_control();
    !id.is_empty() && !id.chars().any(bad)
}

/// LINE WORKS の id は URL の path にそのまま入れるので、[`valid_id`] でない id を断る
pub fn destination(to: To) -> Result<Destination, ApiError> {
    let (id, dest): (String, fn(String) -> Destination) = match to {
        To::User { user_id } => (user_id, Destination::User),
        To::Channel { channel_id } => (channel_id, Destination::Channel),
    };
    if !valid_id(&id) {
        return Err(bad_request("target_invalid", "to has an invalid id"));
    }
    Ok(dest(id))
}

/// トークルームの作成の入力 (members は 1〜100 件で各 id が [`valid_id`]。title は 1〜100 文字・空白だけと制御文字を断る)
pub fn check_channel(members: &[String], title: &str) -> Result<(), ApiError> {
    if members.is_empty()
        || members.len() > CHANNEL_MEMBERS_MAX
        || !members.iter().all(|m| valid_id(m))
    {
        return Err(bad_request(
            "members_invalid",
            "members must be 1 to 100 valid user ids",
        ));
    }
    if title.trim().is_empty()
        || title.chars().count() > NAME_MAX_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(bad_request(
            "title_invalid",
            "title must be 1 to 100 characters without control characters",
        ));
    }
    Ok(())
}

fn image_data_invalid() -> ApiError {
    bad_request("image_data_invalid", "data_base64 or file_name is invalid")
}

fn image_too_large() -> ApiError {
    bad_request("image_too_large", "image is larger than 10 MiB")
}

/// image_data のデコードと検証 (デコード後 [`IMAGE_DATA_LIMIT`] まで。`file_name` は multipart のヘッダーに入れるので
/// 空・100 文字超・`" \ /`・制御文字を断る)
pub fn image_file(
    content_type: ImageType,
    data_base64: &str,
    file_name: &str,
) -> Result<ImageFile, ApiError> {
    use base64::Engine;
    let bad_name = |c: char| matches!(c, '"' | '\\' | '/') || c.is_control();
    if file_name.trim().is_empty()
        || file_name.chars().count() > NAME_MAX_CHARS
        || file_name.chars().any(bad_name)
    {
        return Err(image_data_invalid());
    }
    // デコードする前に長さで大きすぎるものを断る (base64 は 3 バイトを 4 文字に)
    if data_base64.len() > IMAGE_DATA_LIMIT / 3 * 4 + 4 {
        return Err(image_too_large());
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(data_base64)
        .map_err(|_| image_data_invalid())?;
    if data.is_empty() {
        return Err(image_data_invalid());
    }
    if data.len() > IMAGE_DATA_LIMIT {
        return Err(image_too_large());
    }
    Ok(ImageFile {
        file_name: file_name.to_owned(),
        content_type: content_type.mime(),
        data,
    })
}

/// 中身の検証 (text は空白だけを断る。画像の URL は https だけ。画像のバイト列は [`image_file`])
pub fn content(c: &MessageContent) -> Result<Outgoing<'_>, ApiError> {
    match c {
        MessageContent::Text { text } => {
            check_text(text)?;
            Ok(Outgoing::Content(Content::Text(text)))
        }
        MessageContent::ImageData {
            content_type,
            data_base64,
            file_name,
        } => Ok(Outgoing::ImageFile(image_file(
            *content_type,
            data_base64,
            file_name,
        )?)),
        MessageContent::Image {
            original_url,
            preview_url,
        } => {
            let https = |u: &str| u.len() > "https://".len() && u.starts_with("https://");
            if !(https(original_url) && https(preview_url)) {
                return Err(bad_request(
                    "image_url_invalid",
                    "original_url and preview_url must be https URLs",
                ));
            }
            Ok(Outgoing::Content(Content::Image {
                original_url,
                preview_url,
            }))
        }
    }
}

/// token の口の scope の許可リスト
pub fn check_scope(scope: &str) -> Result<(), ApiError> {
    if ALLOWED_SCOPES.contains(&scope) {
        Ok(())
    } else {
        Err(bad_request(
            "scope_not_allowed",
            "scope must be one of bot / board.read / directory.read",
        ))
    }
}

/// 空白だけの本文は送らない (rust と同じ本文)
pub fn check_text(text: &str) -> Result<(), ApiError> {
    if text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "text_required", "message": "text is empty"})),
        ));
    }
    Ok(())
}

/// recipient 行が LINE WORKS の個人宛として使えるか (rust の `validate_lineworks_recipient` と同じ語と順)
pub fn lineworks_user_id(row: &RecipientRow) -> Result<&str, ApiError> {
    if row.provider != "lineworks" {
        return Err(bad_request(
            "recipient_not_lineworks",
            &format!("recipient provider is {}", row.provider),
        ));
    }
    let user_id = row.lineworks_user_id.as_deref().ok_or_else(|| {
        bad_request(
            "recipient_not_lineworks",
            "recipient has no lineworks_user_id",
        )
    })?;
    if !row.enabled {
        return Err(bad_request("recipient_disabled", "recipient is disabled"));
    }
    Ok(user_id)
}

/// 上流の失敗の応答 (502。rust の `upstream_error` と同じ形で、`message` は [`SendError`] の文)。
/// Private Key が読めないのは上流ではないので 500 `private_key_invalid`
pub fn send_error_response(e: &SendError) -> ApiError {
    match e {
        SendError::PrivateKey => internal_error_msg("private_key_invalid"),
        _ => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "upstream_error", "message": e.to_string()})),
        ),
    }
}

/// 読み取りの失敗の応答。LINE WORKS が権限で断ったら 403 `missing_scope` (rust の notify の `scope_error` と同じ形)、
/// ほかは [`send_error_response`]
pub fn read_error_response(e: &SendError, scope: &str) -> ApiError {
    if e.is_forbidden() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "missing_scope",
                "scope": scope,
                "message": format!("LINE WORKS Developer Console で {scope} scope を追加してください"),
            })),
        );
    }
    send_error_response(e)
}

impl SendState {
    fn fail(&self, stage: &str, e: &tokio_postgres::Error, msg: &str) -> ApiError {
        (self.log)(&format!("lineworks-send: {stage} failed: db ({})", kind(e)));
        internal_error_msg(msg)
    }

    /// bot の設定を復号して送れる形にする (rust の `resolve_bot_config`。鍵の有無はここで見る)
    pub(crate) fn credentials(
        &self,
        row: BotConfigRow,
    ) -> Result<(Credentials, Arc<str>), ApiError> {
        let Some(sso_key) = self.sso_key.as_deref() else {
            (self.log)("lineworks-send: SSO_ENCRYPTION_KEY not set");
            return Err(internal_error_msg("encryption_key_missing"));
        };
        let client_secret = decrypt_secret(&row.client_secret_encrypted, sso_key).map_err(|e| {
            (self.log)(&format!("lineworks-send: decrypt client_secret: {e}"));
            internal_error_msg("decrypt_failed")
        })?;
        let Some(private_key) = self.private_key.clone() else {
            (self.log)("lineworks-send: LINEWORKS_PRIVATE_KEY not set");
            return Err(internal_error_msg("private_key_missing"));
        };
        Ok((
            Credentials {
                client_id: row.client_id,
                client_secret,
                service_account: row.service_account,
                bot_id: row.bot_id,
            },
            private_key,
        ))
    }

    pub(crate) fn client(&self) -> Client<'_> {
        Client {
            http: self.http.as_ref(),
            endpoints: &self.endpoints,
            cache: &self.cache,
            now: (self.now)(),
        }
    }

    fn upstream(&self, e: SendError) -> ApiError {
        (self.log)(&format!("lineworks-send: {e}"));
        send_error_response(&e)
    }

    fn read_failed(&self, e: SendError, scope: &str) -> ApiError {
        (self.log)(&format!("lineworks-read: {e}"));
        read_error_response(&e, scope)
    }

    /// tenant の bot (`bot_config_id` があればその行、無ければ既定の bot。どちらも無ければ 404)
    pub(crate) async fn tenant_bot(
        &self,
        tenant_id: Uuid,
        bot_config_id: Option<Uuid>,
    ) -> Result<BotConfigRow, ApiError> {
        let mut pg = self.pg.lock().await;
        match bot_config_id {
            Some(id) => pg::bot_config_by_id(&mut pg, tenant_id, id)
                .await
                .map_err(|e| self.fail("bot config", &e, "get_bot_config_failed"))?,
            None => pg::bot_config_for_tenant(&mut pg, tenant_id)
                .await
                .map_err(|e| self.fail("bot config", &e, "list_bot_configs_failed"))?,
        }
        .ok_or_else(|| not_found("bot_config_not_found"))
    }

    async fn deliver(
        &self,
        row: BotConfigRow,
        dest: Destination,
        content: Outgoing<'_>,
    ) -> Result<(), ApiError> {
        let (creds, private_key) = self.credentials(row)?;
        let client = self.client();
        match content {
            Outgoing::Content(c) => client.send(&creds, &private_key, &dest, c).await,
            Outgoing::ImageFile(image) => {
                client
                    .send_image_file(&creds, &private_key, &dest, &image)
                    .await
            }
        }
        .map_err(|e| self.upstream(e))
    }
}

async fn send_text(
    State(state): State<SendState>,
    Json(body): Json<SendBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_text(&body.text)?;
    let target = resolve_target(body.channel_id, body.recipient_id)?;
    check_bot_selection(&target, body.bot_config_id)?;
    let (bot, dest) = {
        let mut pg = state.pg.lock().await;
        match target {
            Target::Channel(id) => {
                let row = pg::channel_for_send(&mut pg, id)
                    .await
                    .map_err(|e| state.fail("lookup channel", &e, "get_failed"))?
                    .ok_or_else(|| not_found("channel_not_found"))?;
                let bot = pg::bot_config_by_id(&mut pg, row.tenant_id, row.bot_config_id)
                    .await
                    .map_err(|e| state.fail("bot config", &e, "get_bot_config_failed"))?;
                (bot, Destination::Channel(row.channel_id))
            }
            Target::Recipient(id) => {
                let row = pg::recipient_for_send(&mut pg, id)
                    .await
                    .map_err(|e| state.fail("lookup recipient", &e, "get_failed"))?
                    .ok_or_else(|| not_found("recipient_not_found"))?;
                let user_id = lineworks_user_id(&row)?.to_owned();
                let bot = match body.bot_config_id {
                    // 指定の bot が使えないときは名前順に戻さず送らない (別の bot から届くのを防ぐ)
                    Some(id) => Some(
                        pg::lineworks_bot_config_by_id(&mut pg, row.tenant_id, id)
                            .await
                            .map_err(|e| state.fail("bot config", &e, "get_bot_config_failed"))?
                            .ok_or_else(|| {
                                bad_request(
                                    "bot_config_unavailable",
                                    "bot_config_id is not an enabled lineworks bot of the tenant",
                                )
                            })?,
                    ),
                    None => pg::bot_config_for_tenant(&mut pg, row.tenant_id)
                        .await
                        .map_err(|e| state.fail("bot config", &e, "list_bot_configs_failed"))?,
                };
                (bot, Destination::User(user_id))
            }
        }
    };
    let bot = bot.ok_or_else(|| internal_error_msg("bot_config_not_found"))?;
    state
        .deliver(bot, dest, Outgoing::Content(Content::Text(&body.text)))
        .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn send_message(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Json(body): Json<MessagesBody>,
) -> Result<StatusCode, ApiError> {
    let content = content(&body.content)?;
    let dest = destination(body.to)?;
    let bot = state.tenant_bot(tenant_id, body.bot_config_id).await?;
    state.deliver(bot, dest, content).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_channel(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Json(body): Json<ChannelsBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_channel(&body.members, &body.title)?;
    let bot = state.tenant_bot(tenant_id, body.bot_config_id).await?;
    let bot_config_id = bot.id;
    let (creds, private_key) = state.credentials(bot)?;
    let channel_id = state
        .client()
        .create_channel(&creds, &private_key, &body.members, &body.title)
        .await
        .map_err(|e| state.upstream(e))?;
    Ok(Json(
        serde_json::json!({ "channel_id": channel_id, "bot_config_id": bot_config_id }),
    ))
}

async fn list_users(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Query(q): Query<UsersQuery>,
) -> Result<Json<Vec<LineworksMember>>, ApiError> {
    let bot = state.tenant_bot(tenant_id, q.bot_config_id).await?;
    let (creds, private_key) = state.credentials(bot)?;
    let members = state
        .client()
        .list_org_users(&creds, &private_key)
        .await
        .map_err(|e| state.read_failed(e, DIRECTORY_SCOPE))?;
    Ok(Json(members))
}

/// 社員アプリに出す連絡先 1 人
#[derive(Debug, Serialize)]
struct Contact {
    name: String,
    /// 「セイ メイ」(LINE WORKS に入れていなければ null)
    kana: Option<String>,
    login_id: Option<String>,
    phones: Vec<String>,
}

async fn contacts(
    state: State<SendState>,
    tenant: Extension<TenantId>,
) -> Result<Json<Vec<Contact>>, ApiError> {
    let query = Query(UsersQuery {
        bot_config_id: None,
    });
    let log = state.log.clone();
    let Json(members) = list_users(state, tenant, query).await?;
    let mut contacts: Vec<Contact> = members
        .into_iter()
        .filter_map(|m| {
            Some(Contact {
                name: m.user_name.filter(|n| !n.is_empty())?,
                kana: m.kana,
                login_id: m.email,
                phones: m.mobiles,
            })
        })
        .collect();
    // 五十音順。フリガナの無い人は後ろに、名前の順で
    contacts.sort_by(|a, b| {
        (a.kana.is_none(), &a.kana, &a.name).cmp(&(b.kana.is_none(), &b.kana, &b.name))
    });
    // 件数だけ (名前・番号は出さない)
    log(&format!(
        "lineworks-contacts: listed {} with_kana {} with_mobile {}",
        contacts.len(),
        contacts.iter().filter(|c| c.kana.is_some()).count(),
        contacts.iter().filter(|c| !c.phones.is_empty()).count(),
    ));
    Ok(Json(contacts))
}

async fn users_by_phone(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Json(body): Json<ByPhoneBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // 携帯の番号が 1 つも無ければ LINE WORKS を引かない
    let search = body.search.as_deref().and_then(search_digits);
    if search.is_none() && !body.numbers.iter().any(|n| mobile(n).is_some()) {
        return Ok(Json(
            serde_json::json!({ "users": [], "shared": [], "found": [] }),
        ));
    }
    let query = Query(UsersQuery {
        bot_config_id: None,
    });
    let log = state.log.clone();
    let Json(members) = list_users(State(state), Extension(TenantId(tenant_id)), query).await?;
    let asked = body.numbers.len();
    let (users, shared) = owners(body.numbers, &members);
    // 件数だけ (番号・名前・id は出さない)。メンバーに番号がどれだけ入っているかを、ここでしか測れない
    log(&format!(
        "lineworks-by-phone: asked {asked} matched {} shared {} members {} with_mobile {}",
        users.len(),
        shared.len(),
        members.len(),
        members.iter().filter(|m| !m.mobiles.is_empty()).count(),
    ));
    let found: Vec<_> = members
        .iter()
        .filter(|m| {
            search
                .as_ref()
                .is_some_and(|q| m.mobiles.iter().any(|n| n.contains(q.as_str())))
        })
        .map(|m| &m.user_id)
        .collect();
    Ok(Json(
        serde_json::json!({ "users": users, "shared": shared, "found": found }),
    ))
}

async fn channel_info(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Query(q): Query<ChannelInfoQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let channel_id = q
        .channel_id
        .filter(|c| !c.trim().is_empty())
        .ok_or_else(|| bad_request("channel_id_required", "channel_id is required"))?;
    let bot = state.tenant_bot(tenant_id, q.bot_config_id).await?;
    let (creds, private_key) = state.credentials(bot)?;
    let title = state
        .client()
        .channel_title(&creds, &private_key, &channel_id)
        .await
        .map_err(|e| state.read_failed(e, SEND_SCOPE))?;
    Ok(Json(serde_json::json!({ "title": title })))
}

async fn login_activity(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Query(q): Query<LoginActivityQuery>,
) -> Result<Json<Vec<LoginActivityEntry>>, ApiError> {
    let days = q.days.max(0);
    let bot = state.tenant_bot(tenant_id, q.bot_config_id).await?;
    let (creds, private_key) = state.credentials(bot)?;
    let client = state.client();
    let members = client
        .list_org_users(&creds, &private_key)
        .await
        .map_err(|e| state.read_failed(e, DIRECTORY_SCOPE))?;
    let combined = activity::get_or_fetch(
        &state.activity,
        tenant_id,
        &client,
        &creds,
        &private_key,
        &members,
        &*state.log,
    )
    .await
    .map_err(|e| match e {
        ActivityError::Upstream(e) => state.read_failed(e, AUDIT_SCOPE),
        ActivityError::Csv(msg) => {
            (state.log)(&format!("lineworks-read: auth audit csv: {msg}"));
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "csv_columns_not_recognized", "message": msg})),
            )
        }
    })?;
    let now = activity::to_datetime(client.now);
    Ok(Json(activity::entries(members, &combined, now, days)))
}

async fn issue_token(
    State(state): State<SendState>,
    Extension(TenantId(tenant_id)): Extension<TenantId>,
    Json(body): Json<TokenBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_scope(&body.scope)?;
    let row = {
        let mut pg = state.pg.lock().await;
        pg::bot_config_by_id(&mut pg, tenant_id, body.bot_config_id)
            .await
            .map_err(|e| state.fail("bot config", &e, "get_bot_config_failed"))?
    }
    .ok_or_else(|| not_found("bot_config_not_found"))?;
    let (creds, private_key) = state.credentials(row)?;
    let (access_token, expires_at) = state
        .client()
        .access_token(&creds, &private_key, &body.scope)
        .await
        .map_err(|e| state.upstream(e))?;
    // 応答に載せるのはこの 3 つだけ (Client Secret・Private Key・Client ID・Service Account は載せない)
    Ok(Json(serde_json::json!({
        "access_token": access_token,
        "expires_at": expires_at,
        "bot_id": creds.bot_id,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(r: ApiError) -> (u16, serde_json::Value) {
        (r.0.as_u16(), r.1 .0)
    }

    /// Bot 設定の保存 (`POST /api/admin/bot/configs`) は暗号化に `sso_key` を使う。一覧に無いと本番で鍵が渡らず必ず 500
    #[test]
    fn secret_paths_cover_bot_configs() {
        assert!(SECRET_PATHS.contains(&crate::bot_admin::BOT_CONFIGS_PATH));
        // LINE WORKS を呼ぶ口を足したら、ここの一覧にも載せる (載せ忘れると、試験は通って本番でだけ鍵が無い)
        let source = include_str!("routes.rs");
        let tenant =
            &source[source.find("pub fn router()").unwrap()..source.find(".route_layer(").unwrap()];
        let routed: Vec<&str> = tenant
            .split(|c: char| !(c.is_ascii_uppercase() || c == '_'))
            .filter(|w| w.ends_with("_PATH"))
            .collect();
        let list = &source[source.find("pub const SECRET_PATHS").unwrap()..];
        let list = &list[..list.find("];").unwrap()];
        assert!(routed.contains(&"CONTACTS_PATH"));
        let missing: Vec<_> = routed
            .iter()
            .filter(|name| !list.contains(&format!("    {name},")))
            .collect();
        assert_eq!(missing, Vec::<&&str>::new());
        assert!(!SECRET_PATHS.contains(&crate::bot_admin::BOT_CONFIG_PATH));
    }

    #[test]
    fn targets() {
        let (c, r) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(resolve_target(Some(c), None).unwrap(), Target::Channel(c));
        assert_eq!(resolve_target(None, Some(r)).unwrap(), Target::Recipient(r));
        assert_eq!(
            err(resolve_target(Some(c), Some(r)).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "target_ambiguous", "message": "specify exactly one of channel_id / recipient_id"})
            )
        );
        assert_eq!(
            err(resolve_target(None, None).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "target_required", "message": "channel_id or recipient_id is required"})
            )
        );
    }

    #[test]
    fn bot_selection() {
        let (c, r, b) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        assert!(check_bot_selection(&Target::Channel(c), None).is_ok());
        assert!(check_bot_selection(&Target::Recipient(r), None).is_ok());
        assert!(check_bot_selection(&Target::Recipient(r), Some(b)).is_ok());
        assert_eq!(
            err(check_bot_selection(&Target::Channel(c), Some(b)).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "bot_config_not_allowed", "message": "bot_config_id is only for recipient_id"})
            )
        );
        let body: SendBody = serde_json::from_value(
            serde_json::json!({"recipient_id": r, "bot_config_id": b, "text": "hi"}),
        )
        .unwrap();
        assert_eq!(body.bot_config_id, Some(b));
    }

    #[test]
    fn body_null_is_unspecified() {
        let id = Uuid::from_u128(3);
        let b: SendBody = serde_json::from_value(
            serde_json::json!({"channel_id": null, "recipient_id": id, "text": "hi"}),
        )
        .unwrap();
        assert_eq!(
            resolve_target(b.channel_id, b.recipient_id).unwrap(),
            Target::Recipient(id)
        );
        let b: SendBody =
            serde_json::from_value(serde_json::json!({"channel_id": id, "text": "hi"})).unwrap();
        assert_eq!(
            resolve_target(b.channel_id, b.recipient_id).unwrap(),
            Target::Channel(id)
        );
    }

    #[test]
    fn text() {
        assert!(check_text("x").is_ok());
        for t in ["", "  \n\t"] {
            assert_eq!(
                err(check_text(t).unwrap_err()),
                (
                    400,
                    serde_json::json!({"error": "text_required", "message": "text is empty"})
                )
            );
        }
    }

    fn recipient() -> RecipientRow {
        RecipientRow {
            tenant_id: Uuid::from_u128(9),
            provider: "lineworks".into(),
            lineworks_user_id: Some("lw-user-1".into()),
            enabled: true,
        }
    }

    #[test]
    fn recipients() {
        assert_eq!(lineworks_user_id(&recipient()).unwrap(), "lw-user-1");
        let mut r = recipient();
        r.provider = "line".into();
        assert_eq!(
            err(lineworks_user_id(&r).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "recipient_not_lineworks", "message": "recipient provider is line"})
            )
        );
        let mut r = recipient();
        r.lineworks_user_id = None;
        assert_eq!(
            err(lineworks_user_id(&r).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "recipient_not_lineworks", "message": "recipient has no lineworks_user_id"})
            )
        );
        let mut r = recipient();
        r.enabled = false;
        assert_eq!(
            err(lineworks_user_id(&r).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "recipient_disabled", "message": "recipient is disabled"})
            )
        );
    }

    #[test]
    fn destinations() {
        let user = |s: &str| To::User { user_id: s.into() };
        let channel = |s: &str| To::Channel {
            channel_id: s.into(),
        };
        assert_eq!(
            destination(user("u@example")).unwrap(),
            Destination::User("u@example".into())
        );
        assert_eq!(
            destination(channel("ch-1")).unwrap(),
            Destination::Channel("ch-1".into())
        );
        for bad in ["", "a/b", "a?b", "a#b", "a%2F", "a b", "a\u{1}"] {
            for to in [user(bad), channel(bad)] {
                assert_eq!(
                    err(destination(to).unwrap_err()),
                    (
                        400,
                        serde_json::json!({"error": "target_invalid", "message": "to has an invalid id"})
                    )
                );
            }
        }
    }

    #[test]
    fn contents() {
        let text = MessageContent::Text { text: "hi".into() };
        assert_eq!(
            content(&text).unwrap(),
            Outgoing::Content(Content::Text("hi"))
        );
        let blank = MessageContent::Text { text: " ".into() };
        assert_eq!(
            err(content(&blank).unwrap_err()),
            (
                400,
                serde_json::json!({"error": "text_required", "message": "text is empty"})
            )
        );
        let image = |o: &str, p: &str| MessageContent::Image {
            original_url: o.into(),
            preview_url: p.into(),
        };
        assert_eq!(
            content(&image("https://a/1", "https://a/2")).unwrap(),
            Outgoing::Content(Content::Image {
                original_url: "https://a/1",
                preview_url: "https://a/2"
            })
        );
        for (o, p) in [
            ("http://a/1", "https://a/2"),
            ("https://a/1", "ftp://a/2"),
            ("https://", "https://a/2"),
            ("", ""),
        ] {
            assert_eq!(
                err(content(&image(o, p)).unwrap_err()),
                (
                    400,
                    serde_json::json!({"error": "image_url_invalid", "message": "original_url and preview_url must be https URLs"})
                )
            );
        }
    }

    #[test]
    fn messages_body_shapes() {
        let b: MessagesBody = serde_json::from_value(serde_json::json!({
            "to": {"channel_id": "c"},
            "content": {"type": "image", "original_url": "https://a", "preview_url": "https://b"}
        }))
        .unwrap();
        assert_eq!(b.bot_config_id, None);
        assert_eq!(
            b.to,
            To::Channel {
                channel_id: "c".into()
            }
        );
        for bad in [
            serde_json::json!({"to": {"user_id": "u", "channel_id": "c"}, "content": {"type": "text", "text": "x"}}),
            serde_json::json!({"to": {}, "content": {"type": "text", "text": "x"}}),
            serde_json::json!({"to": {"user_id": "u"}, "content": {"type": "file", "url": "x"}}),
            serde_json::json!({"to": {"user_id": "u"}, "content": {"type": "text", "text": "x", "extra": 1}}),
        ] {
            assert!(serde_json::from_value::<MessagesBody>(bad).is_err());
        }
    }

    #[test]
    fn scopes() {
        for s in ["bot", "board.read", "directory.read"] {
            assert!(check_scope(s).is_ok());
        }
        for s in ["", "BOT", "bot board.read", "user.read", "bot "] {
            assert_eq!(
                err(check_scope(s).unwrap_err()),
                (
                    400,
                    serde_json::json!({"error": "scope_not_allowed", "message": "scope must be one of bot / board.read / directory.read"})
                )
            );
        }
    }

    #[test]
    fn read_errors() {
        let forbidden = [
            SendError::ReadStatus("users", 403, None),
            SendError::TokenStatus(400, Some("Forbidden".into())),
            SendError::SendStatus(401, Some("ACCESS_FORBIDDEN".into())),
        ];
        for e in forbidden {
            assert!(e.is_forbidden());
            assert_eq!(
                err(read_error_response(&e, "audit.read")),
                (
                    403,
                    serde_json::json!({"error": "missing_scope", "scope": "audit.read", "message": "LINE WORKS Developer Console で audit.read scope を追加してください"})
                )
            );
        }
        for e in [
            SendError::ReadStatus("users", 500, Some("SERVER".into())),
            SendError::Redirect("audit"),
            SendError::PrivateKey,
        ] {
            assert!(!e.is_forbidden());
            assert_eq!(
                err(read_error_response(&e, "audit.read")),
                err(send_error_response(&e))
            );
        }
        let q: LoginActivityQuery = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((q.days, q.bot_config_id), (3, None));
    }

    #[test]
    fn send_errors() {
        assert_eq!(
            err(send_error_response(&SendError::PrivateKey)),
            (
                500,
                serde_json::json!({"error": "internal_error", "message": "private_key_invalid"})
            )
        );
        assert_eq!(
            err(send_error_response(&SendError::SendStatus(500, None))),
            (
                502,
                serde_json::json!({"error": "upstream_error", "message": "Send failed: HTTP 500"})
            )
        );
    }

    /// トークルームの作成の口: 秘密値を引く口に入っていること (無いと private_key が None で 500)・members と title の検査
    #[test]
    fn channels_input() {
        assert!(SECRET_PATHS.contains(&CHANNELS_PATH));
        let ids = |n: usize| (0..n).map(|i| format!("u{i}")).collect::<Vec<_>>();
        assert!(check_channel(&ids(1), "alc報告 山田").is_ok());
        assert!(check_channel(&ids(100), &"あ".repeat(100)).is_ok());
        let members_invalid = (
            400,
            serde_json::json!({"error": "members_invalid", "message": "members must be 1 to 100 valid user ids"}),
        );
        for bad in [
            ids(0),
            ids(101),
            vec!["u1".into(), "a/b".into()],
            vec!["".into()],
            vec!["a b".into()],
        ] {
            assert_eq!(err(check_channel(&bad, "t").unwrap_err()), members_invalid);
        }
        let title_invalid = (
            400,
            serde_json::json!({"error": "title_invalid", "message": "title must be 1 to 100 characters without control characters"}),
        );
        for bad in ["", "  ", "a\nb", "a\u{7}", &"あ".repeat(101)] {
            assert_eq!(err(check_channel(&ids(1), bad).unwrap_err()), title_invalid);
        }
        assert!(valid_id("u@example") && !valid_id("a%2F") && !valid_id("a?b"));
        let b: ChannelsBody =
            serde_json::from_value(serde_json::json!({"members": ["u1"], "title": "t"})).unwrap();
        assert_eq!(
            (b.bot_config_id, b.members, b.title),
            (None, vec!["u1".to_owned()], "t".to_owned())
        );
        assert!(serde_json::from_value::<ChannelsBody>(serde_json::json!({"title": "t"})).is_err());
    }

    /// image_data: 3 つの形式・base64 のデコード・file_name の検査・10 MiB の上限 (デコードの前と後)
    #[test]
    fn image_data_input() {
        use base64::Engine;
        let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        for (t, mime) in [
            (ImageType::Png, "image/png"),
            (ImageType::Jpeg, "image/jpeg"),
            (ImageType::Webp, "image/webp"),
            (ImageType::Gif, "image/gif"),
        ] {
            assert_eq!(
                image_file(t, &enc(b"\x89PNG"), "1.png").unwrap(),
                ImageFile {
                    file_name: "1.png".into(),
                    content_type: mime,
                    data: b"\x89PNG".to_vec()
                }
            );
        }
        let invalid = (
            400,
            serde_json::json!({"error": "image_data_invalid", "message": "data_base64 or file_name is invalid"}),
        );
        let long_name = "a".repeat(101);
        for (data, name) in [
            ("@@@".to_owned(), "1.png"),
            (String::new(), "1.png"),
            (enc(b"x"), ""),
            (enc(b"x"), " "),
            (enc(b"x"), "a\"b.png"),
            (enc(b"x"), "a\\b.png"),
            (enc(b"x"), "a/b.png"),
            (enc(b"x"), "a\r\nb.png"),
            (enc(b"x"), long_name.as_str()),
        ] {
            assert_eq!(
                err(image_file(ImageType::Png, &data, name).unwrap_err()),
                invalid
            );
        }
        let too_large = (
            400,
            serde_json::json!({"error": "image_too_large", "message": "image is larger than 10 MiB"}),
        );
        // ちょうど 10 MiB は通る。1 バイト超えるとデコードの後で、ずっと大きいとデコードの前に断る
        assert_eq!(
            image_file(ImageType::Png, &enc(&vec![1; IMAGE_DATA_LIMIT]), "1.png")
                .unwrap()
                .data
                .len(),
            IMAGE_DATA_LIMIT
        );
        for data in [
            enc(&vec![1; IMAGE_DATA_LIMIT + 1]),
            "A".repeat(IMAGE_DATA_LIMIT / 3 * 4 + 8),
        ] {
            assert_eq!(
                err(image_file(ImageType::Png, &data, "1.png").unwrap_err()),
                too_large
            );
        }
        // content と body の形
        let c: MessageContent = serde_json::from_value(serde_json::json!({
            "type": "image_data", "content_type": "image/jpeg", "data_base64": enc(b"j"), "file_name": "2.jpg"
        }))
        .unwrap();
        assert_eq!(
            content(&c).unwrap(),
            Outgoing::ImageFile(ImageFile {
                file_name: "2.jpg".into(),
                content_type: "image/jpeg",
                data: b"j".to_vec()
            })
        );
        let bad = MessageContent::ImageData {
            content_type: ImageType::Png,
            data_base64: "!".into(),
            file_name: "1.png".into(),
        };
        assert_eq!(err(content(&bad).unwrap_err()), invalid);
        for bad in [
            serde_json::json!({"type": "image_data", "content_type": "image/bmp", "data_base64": "eA==", "file_name": "1.bmp"}),
            serde_json::json!({"type": "image_data", "content_type": "image/png", "data_base64": "eA=="}),
        ] {
            assert!(serde_json::from_value::<MessageContent>(bad).is_err());
        }
    }
}
