# alc-lineworks-worker

LINE WORKS の Bot API を使う Cloudflare Worker `alc-lineworks` (workers-rs + tokio-postgres)。rust-alc-api (Cloud Run) から送信を分ける
(Refs ohishi-exp/rust-leave-worker#1)。**LINE WORKS の App の Private Key は Secrets Store の `LINEWORKS_PRIVATE_KEY` の 1 か所だけ**で、
bot を足すたびに登録画面へ PEM を貼らなくてよくする (bot_configs の `private_key_encrypted` は読まない)。
型は ohishi-exp/rust-leave-worker・ippoan/alc-dtako-worker と同じ。

## 口

入口は auth-worker からの Service Binding だけ (本番・staging とも `workers_dev` / `preview_urls` = false、route 無し。
`scripts/check-exposure.sh` と陰性対照 `check-exposure-test.sh` が CI で検査する)。Worker 自身は呼び手を認証しない。

### `POST /api/internal/lineworks/send`

rust-alc-api の同じ口 (`alc-notify::lineworks_channels::send_text_internal`) と同じ契約。呼び元 (ohishi-exp/rust-leave-worker の cron・
ohishi-exp/nuxt-dtako-admin の dtako-scraper-relay・ippoan/auth-worker の device-notify) は status (2xx か) と失敗の本文しか読まない。

- body: `{"channel_id": "<lineworks_channels.id>", "text": "…"}` か `{"recipient_id": "<notify_recipients.id>", "bot_config_id": "<bot_configs.id>"?, "text": "…"}`
  (キー無しと `null` は同じ「未指定」)。tenant のヘッダーは見ない — tenant は行から引く。
  `bot_config_id` は recipient 宛のときだけ (個人宛てに使う bot の指定。channel 宛と一緒だと 400)
- 流れ: 宛先の行 id → SECURITY DEFINER の `alc_api.lookup_lineworks_channel_for_send` (migration 129) / `lookup_notify_recipient_for_send` (130)
  で tenant を引く (`tenant_tx(Uuid::nil())` の中で呼ぶ) → その tenant の `tenant_tx` で bot_configs を読む → `client_secret_encrypted` を
  `SSO_ENCRYPTION_KEY` で復号 → JWT (RS256) → access token (scope `bot`) → 送信
- bot の選び方: channel 宛は行の `bot_config_id`。recipient 宛は `bot_config_id` があればその bot
  (recipient 行から決めた tenant の `provider = 'lineworks'` かつ有効な行だけ。使えなければ 400 で、名前順には戻さず送らない)、無ければ
  tenant の `provider = 'lineworks'` かつ有効な bot のうち `name` の順で最初 (rust と同じ。同名は id の順)
- 送信先: `POST https://www.worksapis.com/v1.0/bots/{bot_id}/channels/{channel_id}/messages` / `…/users/{user_id}/messages`

| status | 本文 | いつ |
|---|---|---|
| 200 | `{"ok":true}` | 送れた |
| 400 | `{"error":"text_required","message":"text is empty"}` | text が空白だけ |
| 400 | `{"error":"target_ambiguous",…}` / `{"error":"target_required",…}` | 宛先が両方 / どちらも無い |
| 400 | `{"error":"recipient_not_lineworks",…}` / `{"error":"recipient_disabled",…}` | recipient が LINE WORKS 宛でない / 無効 |
| 400 | `{"error":"bot_config_not_allowed",…}` / `{"error":"bot_config_unavailable",…}` | channel 宛と `bot_config_id` が一緒 / 指定の bot がその tenant に無い・無効・provider が lineworks でない |
| 400・415・422 | axum の既定 | body が読めない (rust と同じ) |
| 404 | `{"error":"channel_not_found"}` / `{"error":"recipient_not_found"}` | 行が無い |
| 500 | `{"error":"internal_error","message":"<語>"}` | `get_failed`・`get_bot_config_failed`・`list_bot_configs_failed` (DB)・`bot_config_not_found`・`encryption_key_missing`・`decrypt_failed`・`private_key_missing`・`private_key_invalid` |
| 502 | `{"error":"upstream_error","message":"<文>"}` | LINE WORKS の失敗 |

rust との違い: 502 の `message` は上流の応答の本文を載せず、`Token issue failed: HTTP 401 (invalid_client)` のように status と LINE WORKS の
エラーの code (英数字と `_.-` の 64 文字まで) だけ。Private Key が読めないのは 502 ではなく 500 `private_key_invalid`。
`private_key_missing` は新しい語 (rust は鍵を DB から読んでいた)。

### `POST /api/internal/lineworks/token`

auth-worker のリッチメニューと MCP の `lineworks_get` が LINE WORKS の API を自分で叩くための access token を出す
(Client Secret と Private Key を auth-worker へ渡さないため。rust-alc-api の `GET /api/admin/bot/configs/{id}/secrets` を消すための段)。

- tenant は `X-Tenant-ID` (auth-worker が付ける。無い・UUID でない → 401)。その tenant の bot_configs の行だけを読む (別 tenant の id は 404)
- body: `{"bot_config_id": "<bot_configs.id>", "scope": "<scope>"}`。scope は `bot`・`board.read`・`directory.read` だけ
  (auth-worker の `lineworks-bot-api.ts`・`lineworks-get-path.ts` が使う値。ほかは 400 `scope_not_allowed`)
- 200: `{"access_token": "…", "expires_at": <UNIX 秒>, "bot_id": "…"}`。**この 3 つだけ** (Client Secret・Private Key・Client ID・
  Service Account は返さない。tests/send_db.rs がキーの集合を固定する)
- 失敗: 404 `bot_config_not_found`・500 (送信の口と同じ語)・502 `upstream_error`

### `POST /api/internal/lineworks/messages`

notify / trouble の worker が tenant を指定して LINE WORKS の id へ直接送る口 (Refs ippoan/rust-alc-api#747)。Service Binding 専用で、
auth-worker の alc-internal-proxy の allowlist には載せない。

- tenant は `X-Tenant-ID` (token の口と同じ layer。無い・UUID でない → 401)。その tenant の bot_configs の行だけを読む
- body:
  ```
  { "bot_config_id": "<bot_configs.id>"?,
    "to": { "user_id": "<LINE WORKS の user id>" } | { "channel_id": "<LINE WORKS の channel id>" },
    "content": { "type": "text", "text": "…" }
             | { "type": "image", "original_url": "https://…", "preview_url": "https://…" }
             | { "type": "image_data", "content_type": "image/png" | "image/jpeg" | "image/webp" | "image/gif", "data_base64": "…", "file_name": "1.png" } }
  ```
  `channel_id` は LINE WORKS 側の id (lineworks_channels の行 id ではない)。`image` は URL 渡し (`originalContentUrl` / `previewImageUrl`)。
  `image_data` は公開の URL を作らずに LINE WORKS へ直接上げる (Refs ippoan/alc-app#1182。画面の写しに氏名が映るため): `POST …/bots/{bot_id}/attachments`
  に `{"fileName"}` → 応答の `uploadUrl` へ multipart/form-data (`resourceName`・`Filedata`。同じ token) → `{"content":{"type":"image","fileId"}}` を送る
  (アップロードの応答に `fileId` があればそちら)。**`uploadUrl` は応答・ログに出さない**。デコード後 10 MiB まで (この口だけ body の上限を 16 MiB に上げてある)
- bot の選び方: `bot_config_id` があればその行 (provider・enabled は見ない)、無ければ tenant の `provider = 'lineworks'` かつ有効な bot の
  うち `name` の順で最初 (rust の alc-trouble・alc-notify の `resolve_lineworks_config` と同じ。送信の口の recipient 宛とも同じ)

| status | 本文 | いつ |
|---|---|---|
| 204 | なし | 送れた |
| 400 | `{"error":"text_required",…}` / `{"error":"target_invalid",…}` / `{"error":"image_url_invalid",…}` | text が空白だけ / id が空か `/ ? # %`・空白を含む / 画像の URL が https でない |
| 400 | `{"error":"image_data_invalid",…}` / `{"error":"image_too_large",…}` | base64 が読めない・空、`file_name` が空・100 文字超・`" \ /`・制御文字を含む / デコード後 10 MiB 超 |
| 401 | — | `X-Tenant-ID` が無い・UUID でない |
| 404 | `{"error":"bot_config_not_found"}` | 指定の bot がその tenant に無い (別 tenant の id も) / 既定の bot が無い |
| 400・415・422 | axum の既定 | body が読めない (`to` に両方のキー・未知の `content.type` 等) |
| 500・502 | 送信の口と同じ | DB・鍵 (`get_bot_config_failed`・`list_bot_configs_failed` ほか) / LINE WORKS の失敗 (本文は載せない) |

### `POST /api/internal/lineworks/channels`

bot がトークルーム (グループ) を作る (Refs ippoan/alc-app#1182。alc-notify が不具合の報告の「alc報告 <報告者名>」グループを作るのに Service Binding で呼ぶ。
alc-internal-proxy には載せない)。tenant と bot の選び方は messages の口と同じ。

- body: `{"bot_config_id": "<bot_configs.id>"?, "members": ["<LINE WORKS の user id>", …], "title": "…"}`
- `POST https://www.worksapis.com/v1.0/bots/{bot_id}/channels` に `{"members": […], "title": "…"}` (scope `bot`)。応答の `channelId` を返す
- 200: `{"channel_id": "…", "bot_config_id": "<作るのに使った bot_configs.id>"}` (呼び手が報告者ごとに保存して、後の送信で同じ bot を指定する)

| status | 本文 | いつ |
|---|---|---|
| 200 | 上 | 作れた |
| 400 | `{"error":"members_invalid",…}` / `{"error":"title_invalid",…}` | members が 0 件・100 件超・id が messages の `to` と同じ検査に通らない / title が空白だけ・100 文字超・制御文字を含む |
| 400・415・422 | axum の既定 | body が読めない |
| 401 / 404 / 500 | messages の口と同じ | `X-Tenant-ID` / bot が無い / DB・鍵 |
| 502 | `{"error":"upstream_error","message":"Write channel failed: HTTP 403 (FORBIDDEN)"}` など | LINE WORKS の失敗 (本文・title・members は載せない) |

### `GET /api/internal/lineworks/users[?bot_config_id=]`

組織のメンバーの一覧 (Refs ippoan/rust-alc-api#747。rust の `alc-notify::clients::lineworks::list_org_users` の移植)。notify の
`GET /notify/lineworks/users` と trouble の `GET /trouble/lineworks/members` を担う worker が Service Binding で呼ぶ
(alc-internal-proxy には載せない)。tenant と bot の選び方は messages の口と同じ。

- `GET https://www.worksapis.com/v1.0/users` を scope `directory.read` で、`responseMetaData.nextCursor` が無くなるまで (cursor は符号化して query へ)
- 200: `[{"user_id": "…", "user_name": "姓 名" | null, "email": "…" | null}]` (rust の `LineworksMember`。notify の `already_registered` は呼び手が足す)

### `GET /api/internal/lineworks/contacts`

社員アプリの連絡先 (Refs ippoan/alc-app#1250)。auth-worker の `/device/phone-contacts` が、登録済みの携帯の署名を確かめた後にだけ呼ぶ。
応答は五十音順の `[{"name":"姓 名","kana":"セイ メイ" | null,"login_id":"…" | null,"phones":["090…"]}]` (携帯の番号だけ。名前の無いメンバーは出さない)。
**メンバーの番号の一覧を返すのはこの口だけ**。tenant・失敗は users の口と同じで、bot はいつも既定のもの。

### `POST /api/internal/lineworks/users/by-phone`

電話番号からメンバーを引く (alc-tenko が、携帯への着信がどの社員からかを決めるときに Service Binding で呼ぶ)。body は `{"numbers":["…"]}`、
応答は `{"users":[{"number":"<送られたまま>","user_id":"…","name":"姓 名" | null}],"shared":["<送られたまま>"]}`。`users` は携帯の番号 (070・080・090。`+81` の形も揃える) で、
持ち主が 1 人に決まるものだけ。`shared` は 2 人以上が同じ番号のもの (誰かは返さない。名前も返さない)。
メンバーの番号の一覧は返さない。`search` (4 桁以上の数字) を付けると、番号にそれを含むメンバーの id を `found` で返す。tenant・bot・失敗は users の口と同じ。

### `GET /api/internal/lineworks/login-activity?days=N[&bot_config_id=]`

ログイン状況 (rust の `alc-notify::lineworks_login_activity` の計算全体。集計は `crates/lineworks/src/activity.rs`)。tenant と bot は users の口と同じ。

- 3 つの信号の一番新しい値: `service=auth` の監査ログ (必須)・`service=message` の監査ログ (best-effort)・掲示板の既読 (投稿の作成日時を下限に。
  掲示板 5 つ・掲示板ごとに投稿 10 件まで。best-effort)。監査ログの窓は now − 30 日 〜 now (31 日ちょうどは LINE WORKS が断る)
- 監査ログのダウンロードは別ホストへの 302。`redirect: "manual"` で受けて `Location` (https だけ) へ `Authorization` を付け直す (5 回まで)
- scope は `directory.read`・`audit.read`・`board.read` を worker の中で取る (token の cache のキーは scope ごと)。**token の口の
  `ALLOWED_SCOPES` には `audit.read` を足さない**
- `days` は既定 3 (負は 0)。`stale` = 記録なし か `days_since_login >= days`。並びは記録なしが先頭、その次はログインが古い順
- 200: `[{"user_id", "user_name", "email", "last_login_at" (RFC3339 | null), "days_since_login" (| null), "stale", "last_login_source" ("auth" | "message" | "board" | null)}]`
- 合成の結果は isolate の中で (tenant, Client ID) ごとに 300 秒使い回す。取る間は lock を握る (監査ログの API を同じ isolate の中で並行に呼ばない)

| status (users・login-activity) | 本文 | いつ |
|---|---|---|
| 200 | 上の配列 | 取れた |
| 400 | axum の既定 | query が読めない (`bot_config_id` が UUID でない・`days` が数でない) |
| 401 / 404 / 500 | messages の口と同じ | `X-Tenant-ID` / bot が無い / DB・鍵 |
| 403 | `{"error":"missing_scope","scope":"directory.read" \| "audit.read","message":"LINE WORKS Developer Console で … scope を追加してください"}` | LINE WORKS が権限で断った (rust と同じ形) |
| 502 | `{"error":"upstream_error","message":"Read users failed: HTTP 500"}` など | LINE WORKS の失敗 (本文は載せない) |
| 502 | `{"error":"csv_columns_not_recognized","message":"member/email column not found"}` | auth の監査ログの見出しが読めない (rust と違い、見出しの中身は載せない) |

### `GET /api/lineworks/deploy-check?to=<LINE WORKS の user_id>[&bot_config_id=]` (本番デプロイの確認)

本番に出したあと、親 (Claude) が auth-worker の verify_eval (GET だけ通る) で 1 回叩くと、新しい版の送信経路で固定文
「alc-lineworks-worker <tag または版の id の先頭 8 文字> を本番に出しました (デプロイ確認)」が **`?to=` の相手に、版ごと 1 回** 届く
(Refs ippoan/rust-alc-api#747。実装は `crates/lineworks/src/deploy_check.rs`)。secret は増やさない。

- 呼び手は auth-worker の browser proxy (`/alc-proxy`)。tenant は proxy が JWT から付け直す `X-Tenant-ID`。メールのヘッダーは見ない
  (verify_eval のログインのメールは LINE WORKS のメールと一致しないため)
- bot は messages / users の口と同じ (`bot_config_id` があればその tenant のその行、無ければ tenant の有効な LINE WORKS の bot の名前順の最初)
- `to` の形は messages の口と同じ検証。`to` がその bot の組織のメンバー (users の口と同じ。`directory.read`) に居なければ送らない
  (任意の id へ送れる口にしない)。`to` は応答・ログに出さない
- 版は `CF_VERSION_METADATA` の id と tag。同じ版・同じ相手にもう送っていれば送らない (送り先ごとに版 1 回)。「送った」の記録は Cache API の
  `caches.default` に (版, tenant, `to` の SHA-256) を鍵にした 1 件 (`src/deploy.rs`。colo ごとなので別の colo から叩けば 2 通目が出得る)
- 送信は送信の口と同じ処理

| status | 本文 | いつ |
|---|---|---|
| 200 | `{"version","tag","sent":true,"reason":"sent"}` | 送って記録した |
| 200 | `… "sent":false,"reason":"already_sent"` | この版・この相手にもう送った |
| 200 | `… "sent":false,"reason":"not_configured"` | 版が取れない |
| 200 | `… "sent":false,"reason":"no_user"` | `X-Tenant-ID` (UUID) か `to` が無い (空も) |
| 200 | `… "sent":false,"reason":"no_bot"` | tenant に使える bot が無い (別 tenant の `bot_config_id` も) |
| 200 | `… "sent":false,"reason":"user_not_found"` | `to` が組織のメンバーに居ない・形が崩れている |
| 400 | axum の既定 | `bot_config_id` が UUID でない |
| 502 | `… "sent":false,"reason":"send_failed"` | DB・鍵・LINE WORKS (メンバーの一覧・送信) の失敗 (本文に識別子・エラー文を入れない。記録しないので次でまた試す) |

### access token の cache

isolate の中で (Client ID, Service Account, scope) ごとに、有効期限の 60 秒前まで使い回す (6 つの口で共有)。

## 配置

| 場所 | 中身 |
|---|---|
| 直下 (`Cargo.toml`・`wrangler.toml`・`src/`) | Worker 本体 (wasm32 専用)。`src/lib.rs` (載せ方・Secrets Store の読み出し・token とログイン状況の cache)・`src/db.rs` (DB への経路)・`src/http.rs` (`worker::Fetch`。GET は `redirect: "manual"`)・`src/tcp.rs` (VPC の binding)・`src/deploy.rs` (deploy-check の記録 = Cache API) |
| `crates/lineworks/` | `routes` (口)・`pg` (SQL)・`jwt` (LINE WORKS の claim。復号と RS256 の署名は kit の `alc-worker-crypto`)・`client` (URL・form・token・送信・読み取り・cache。HTTP は trait 越し)・`activity` (ログイン状況の集計)・`deploy_check` (本番デプロイの確認の口) |
| `scripts/` | 公開範囲の検査と陰性対照・`fetch-migrations.sh` (版は `ALC_MIGRATIONS_REV`)・coverage の gate (登録簿は `coverage_100.toml`) |
| `.github/workflows/` | `ci.yml` (検査) / `deploy.yml` (PR = dry-run・main = staging・タグ `v*` = 本番) / `tag-release.yml` (手動のタグ) |

## binding と secret

| binding | 種類 | 本番 | staging |
|---|---|---|---|
| `LINEWORKS_HYPERDRIVE` | Hyperdrive (vein・dtako と共有の設定) | ○ | — |
| `LINEWORKS_DB_VPC` | Workers VPC (vein の staging と共有) | — | ○ |
| `SSO_ENCRYPTION_KEY` | Secrets Store `sso-encryption-key` (auth-worker と同じ) | ○ | ○ |
| `LINEWORKS_PRIVATE_KEY` | Secrets Store `LINEWORKS_PRIVATE_KEY` (正本は GCP Secret Manager の同名) | ○ | ○ |
| `CF_VERSION_METADATA` | version metadata (`x-worker-version` / `x-worker-tag`・deploy-check の版) | ○ | ○ |

DB への経路は ohishi-exp/rust-leave-worker の `src/db.rs` と同じ (staging = VPC → PgBouncer、本番 = Hyperdrive、ローカル = `--env local` の `DATABASE_URL`)。

## 検査

```bash
bash scripts/check-exposure.sh && bash scripts/check-exposure-test.sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown --release -- -D warnings
bash scripts/fetch-migrations.sh
LINEWORKS_TEST_ADMIN_DATABASE_URL=postgresql://postgres:<pw>@127.0.0.1:<port>/postgres cargo llvm-cov --locked -p lineworks --text > cov.txt
bash scripts/check_coverage_100.sh --use-cache cov.txt
worker-build --release
```

- 単体テスト (47 本): 復号 (rust の ring の暗号文を読み、ここの暗号文を rust が読む・固定の値)・PEM の 2 形式と `\n`・JWT の claim と署名の検証・
  URL と form・token の cache (期限・Service Account・scope ごと)・エラーの文・入力の検証と応答の語・users の全ページ・
  リダイレクトの手での追従と失敗・掲示板の上限・監査ログの CSV (rust の単体テストの期待値)・3 つの信号の合成・しきい値と並び
- 実 DB (tests/send_db.rs、22 本。接続は実行用ロール `alc_api_rt`): 6 つの口を偽の LINE WORKS で端から端まで。lookup の関数の所有者の条件
  (`lookup_owner_condition`: テストの DB は superuser が所有者で両方引ける。所有者を RLS の掛かるロールにすると FORCE RLS の
  `lineworks_channels` は 0 行・`notify_recipients` は 1 行) も確かめる
- 実 DB のテストは `LINEWORKS_TEST_ADMIN_DATABASE_URL` が無ければ失敗する (skip しない)
