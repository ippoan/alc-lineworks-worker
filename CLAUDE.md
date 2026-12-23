# alc-lineworks-worker

LINE WORKS の Worker `alc-lineworks` (Refs ohishi-exp/rust-leave-worker#1)。型は rust-leave-worker・alc-dtako-worker と同じ。
口は 11 個: `GET /api/internal/lineworks/contacts` (社員アプリの連絡先。番号を返すのはここだけ)・ `POST /api/internal/lineworks/send` (rust-alc-api と同じ契約。recipient 宛は `bot_config_id` で bot を指定でき、使えない指定は 400 で名前順に戻さない)・`POST /api/internal/lineworks/token` (auth-worker 向けの access token)・`POST /api/internal/lineworks/messages` (notify / trouble の worker 向け。tenant 指定で text / image (URL か `image_data` のバイト列。後者は添付として上げる。uploadUrl はログに出さない) を user / channel へ)・`POST /api/internal/lineworks/channels` (bot がトークルームを作る。`{members,title}` → `{channel_id,bot_config_id}`。alc-notify の不具合報告のグループ用)・`GET /api/internal/lineworks/users` (組織のメンバー)・`GET /api/internal/lineworks/login-activity` (ログイン状況の集計。audit.read は worker の中だけで使い、token の口では出さない)・`GET /api/internal/lineworks/channel-info?channel_id=` (トークルームの名前 `{title}`。alc-notify が bot の招待のイベントで名前を埋めるのに使う。scope `bot`)・`GET|POST|DELETE /api/admin/bot/configs` と `DELETE /api/admin/bot/configs/{id}` と `GET /api/admin/bot/configs/export` (export は開発者だけで、判定は auth-worker。ここは `X-Tenant-ID` の会社だけを見る。W9) (Bot 設定の管理。rust-alc-api から移植、契約も同じ。browser proxy の `X-Tenant-ID`・`X-User-Role` が admin のときだけ。client / bot secret はここで `SSO_ENCRYPTION_KEY` で暗号化する。`crates/lineworks/src/bot_admin.rs`)・`GET /api/lineworks/deploy-check` (本番デプロイの確認。`?to=` の相手に、版ごと 1 回だけ固定文を送る。記録は Cache API)。
本番デプロイ後は親が auth-worker の verify_eval でこの GET を叩く。送り先は `?to=<LINE WORKS の user_id>` (その tenant = browser proxy の `X-Tenant-ID` の組織のメンバーに居る人だけ。`to` は応答・ログに出さない)。secret は使わない (増やさない)。
直下 = Worker (wasm 専用)、`crates/lineworks/` = 口・SQL・JWT の claim・LINE WORKS の呼び方。
復号 (`decrypt_secret`) と RS256 の署名 (`sign_rs256`) は kit の `alc-worker-crypto` を使う (この repo に写しを置かない)。詳細は `README.md`。

## コマンド
```bash
bash scripts/check-exposure.sh && bash scripts/check-exposure-test.sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --target wasm32-unknown-unknown --release -- -D warnings
bash scripts/fetch-migrations.sh   # 版は scripts/ALC_MIGRATIONS_REV
LINEWORKS_TEST_ADMIN_DATABASE_URL=postgresql://postgres:<pw>@127.0.0.1:<port>/postgres cargo test --workspace
worker-build --release && npx wrangler@4.144.0 deploy --dry-run
```
DB テストは使い捨ての postgres:17 へ。URL が無ければ失敗 (skip しない)。接続ロールは `alc_api_rt`。

## 規範
- 公開範囲を弱めない: 本番・staging とも Service Binding だけ (どの env も `workers_dev`/`preview_urls` = false、route 無し)。
  Hyperdrive は本番だけ。`wrangler.toml` の表の順を変えない (新しい表は placement より後)。
- **秘密値を応答・ログに出さない。** Client Secret・Private Key・access token・送信の本文・行 id を出さない。
  token の口の応答は `access_token`・`expires_at`・`bot_id` の 3 つだけ (テストがキーの集合を固定)。
- Private Key は Secrets Store の `LINEWORKS_PRIVATE_KEY` だけ。`bot_configs.private_key_encrypted` を読まない。
- token の口の scope は `client::ALLOWED_SCOPES` だけ。足すときは auth-worker の使う値を確かめる。
- DB は `PgClient::tenant_tx` + `query_typed` 系だけ。SQL は `crates/lineworks/src/pg.rs` の 1 か所。
  名前付き prepared statement 禁止。WHERE に tenant_id も明示する。
- `coverage_100.toml` の登録を外さない。CI の本数 (lib 51・send_db 36) はテストを足したら上げる。
- public repo: ホスト名・tenant UUID・個人情報を書かない。`v*` タグ = 本番 (Tag Release 手動)。
- kit の rev は直下 `Cargo.toml` の 1 か所 (alc-core-wasm・alc-worker-db・alc-worker-crypto が同じ rev。`cargo tree -i` で出どころが 1 つ)。
