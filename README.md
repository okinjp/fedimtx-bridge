# fedimtx-bridge

Misskey・Mastodon、そして互換 API のあるサーバーのアカウントで本人確認し、Matrix（Tuwunel）などの下流サービスへ OpenID Connect Provider として見せるブリッジです。

Fediverse アカウントを持っている人が、そのアカウントで Matrix へログインできるようになります。パスワードログインはそのまま残ります。既に Matrix アカウントを持っている人は、初回ログインの確認画面から自分のアカウントへ紐付けられます。

- 仕様: [docs/spec.md](docs/spec.md)
- 設定例: [config.example.toml](config.example.toml)（全項目にコメントあり）
- 実装言語: Go（単一の静的バイナリ、CGO 不要）
- ホスト判定と SSRF 対策は [fediprobe](https://github.com/okinjp/fediprobe) を使います

## できること

- 上流の方式を実装名ではなく機能で判定します（MiAuth / Misskey OAuth2 / Mastodon OAuth）。マイナーフォークや互換実装でも、API が合えばログインできます
- 複数の Fediverse アカウントを 1 人に束ねられます（DB モード）。どのアカウントで入っても同じ Matrix アカウントに着地します
- 新規登録の直前に「既存のアカウントはありませんか？」と確認し、既存の Fediverse 連携アカウントでも、パスワードのみの Matrix アカウントでも、その場で紐付けられます
- 新規作成の関門（bot 判定・アカウント作成日・ホストごとの件数・自動保留と管理者承認）と、外したアカウントの再登録冷却
- 上流アカウントの生存確認。凍結・削除・ホスト消滅のときに Matrix 側をロック／ログアウトする設定もできます（既定は触りません）
- 上流へ同時に出すリクエスト量の天井。ログイン開始が上流への増幅にならないようにしています

## 動作モード

| モード | 用途 |
|---|---|
| `stateless` | DB なし。ログインのたびに上流で確認し、上流トークンはその場で失効させます。束ね・生存確認はありません |
| `sqlite` | 単一ノード向け。束ね・関門・生存確認が使えます |
| `postgres` | 複数ノード向け。全ノードに同じ設定ファイルを配ります |

迷ったら `sqlite` から始めるのがおすすめです。`sub` の作り方はモードによらないので、stateless から DB モードへ移っても下流の紐づけは切れません。

## ビルド

Go 1.26 以上が必要です。

```sh
git clone https://github.com/okinjp/fedimtx-bridge.git
cd fedimtx-bridge
CGO_ENABLED=0 go build -trimpath -o fedimtx-bridge ./cmd/fedimtx-bridge
```

## セットアップ（sqlite + Tuwunel 同居の例）

ブリッジは `auth.example.org`、Matrix の server_name は `matrix.example.org` とします。読み替えてください。

### 1. 配置と鍵

```sh
useradd --system --home /var/lib/fedimtx-bridge --shell /usr/sbin/nologin fedimtx
install -d -o root -g fedimtx -m 750 /etc/fedimtx-bridge /etc/fedimtx-bridge/clients
install -d -o fedimtx -g fedimtx -m 750 /var/lib/fedimtx-bridge
install -m 755 fedimtx-bridge /usr/local/bin/fedimtx-bridge

cd /etc/fedimtx-bridge
fedimtx-bridge keygen -out signing-2026-12.pem
fedimtx-bridge secretgen -out cookie.key
fedimtx-bridge secretgen -out code.key
fedimtx-bridge secretgen -out sub.key
fedimtx-bridge secretgen -out upstream.key
fedimtx-bridge secretgen -out clients/fedi-bridge.secret
chown root:fedimtx *.key *.pem clients/fedi-bridge.secret
chmod 640 *.key *.pem clients/fedi-bridge.secret
```

`sub.key` を失うと全員の紐づけが切れます。鍵と DB は別々にバックアップしてください。

### 2. ブリッジ設定 `/etc/fedimtx-bridge/config.toml`

```toml
[server]
listen = "127.0.0.1:18080"
# OIDC の iss。後から変えると Tuwunel 側の紐づけが切れます
issuer = "https://auth.example.org"
mode = "sqlite"
name = "example.org"
# operator_url = "https://example.org/about"
# ログイン画面に出すおすすめのサーバー(任意、表示だけの近道)
# recommended = [{ host = "mi.example.org", name = "みおきー" }]

[keys]
cookie_key_file   = "/etc/fedimtx-bridge/cookie.key"
code_key_file     = "/etc/fedimtx-bridge/code.key"
sub_key_file      = "/etc/fedimtx-bridge/sub.key"
upstream_key_file = "/etc/fedimtx-bridge/upstream.key"

# 署名鍵。90 日ごとに新しい鍵を足し、置き換えられた鍵は 30 日後に設定から外します
[[keys.signing]]
file = "/etc/fedimtx-bridge/signing-2026-12.pem"
created = 2026-12-01T00:00:00Z

[[clients]]
id = "fedi-bridge"
secret_file = "/etc/fedimtx-bridge/clients/fedi-bridge.secret"
redirect_uris = ["https://matrix.example.org/_tuwunel/sso/callback/fedi-bridge"]

[localpart]
template = "{user}={host}"

[servers]
mode = "open"   # "allowlist" にすると allow のホストだけ受け付けます
allow = []
deny = []

[database]
path = "/var/lib/fedimtx-bridge/bridge.db"

[on_dead]
suspended = "none"
deleted = "none"
host_gone = "none"

[matrix]
server_name = "matrix.example.org"
```

関門・セッション鮮度・上流予算は既定で動きます。全項目は [config.example.toml](config.example.toml) を見てください。

既存 Matrix アカウントへの自己紐付け（確認画面の Matrix ログインフォーム）を出すには、`[matrix]` に `base_url`・`server_name`・`admin_token_file`・`admin_room_id` の四つが要ります。`admin_token_file` は、サーバー管理者で管理部屋に参加しているアカウントの、ブリッジ専用デバイスのアクセストークンを書いたファイルです（表示せずファイルへ直接書き、`root:fedimtx` 640）。`admin_room_id` は別名ではなく部屋 ID（`!xxxx:matrix.example.org`）で書きます。

```toml
[matrix]
base_url = "http://127.0.0.1:8080"   # ローカルのリバースプロキシ受け。Host には server_name が使われます
server_name = "matrix.example.org"
admin_token_file = "/etc/fedimtx-bridge/matrix-admin.token"
admin_room_id = "!roomid:matrix.example.org"
```

確認と起動:

```sh
fedimtx-bridge check -config /etc/fedimtx-bridge/config.toml
fedimtx-bridge serve -config /etc/fedimtx-bridge/config.toml
```

### 3. systemd

```ini
[Unit]
Description=fedimtx-bridge
After=network.target

[Service]
User=fedimtx
Group=fedimtx
ExecStart=/usr/local/bin/fedimtx-bridge serve -config /etc/fedimtx-bridge/config.toml
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/fedimtx-bridge

[Install]
WantedBy=multi-user.target
```

### 4. リバースプロキシ

ブリッジ本体は平文 HTTP で待ち受けるので、TLS 終端プロキシの後ろに置き、プロキシ側で HSTS を付けてください。Cookie は `__Host-` + Secure なので、ブラウザからは常に https で届く必要があります。

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name auth.example.org;
    # ssl_certificate / ssl_certificate_key は各自のもの

    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Cloudflare の後ろに置く場合、Email Address Obfuscation が `@user@host` 形式のアカウント名を伏せることがあります。ブリッジの HTML は `Cache-Control: no-store, no-transform` を返すので対象外になります。Tuwunel 側の画面で出る場合は、そのホストだけ Configuration Rule で Off にしてください。

### 5. Tuwunel 側

```toml
[global]
# パスワードと各プロバイダを並べた選択画面を出します。
# 無いと Element Web などでは既定プロバイダへ直行します
oidc_native_auth = true

[[global.identity_provider]]
brand = "Fediverse"
client_id = "fedi-bridge"
issuer_url = "https://auth.example.org"
# ブリッジ側の secret は Tuwunel の実行ユーザーから読めない権限にしてあるので、
# 複製を Tuwunel 側に置いてそちらを指します。回すときは両方を更新してください
client_secret_file = "/etc/tuwunel/fedi-bridge.secret"
callback_url = "https://matrix.example.org/_tuwunel/sso/callback/fedi-bridge"
scope = ["openid", "profile"]
trusted = false
registration = true
userid_claims = ["username"]
unique_id_fallbacks = false
```

- `trusted = true` は乗っ取りにつながるので禁止です
- `/_tuwunel/` がプロキシを通ること（callback がここに来ます）
- ボタンの文言（「Or sign in with fediverse」など）は `brand` から作られます

### 6. 動作確認

```sh
curl -s https://auth.example.org/.well-known/openid-configuration
curl -s https://auth.example.org/healthz
curl -s "https://matrix.example.org/_matrix/client/v3/login"
```

最後の応答に `m.login.sso` と `fedi-bridge` が出れば入口はできています。あとは自分の Fediverse アカウントでログインして、新規登録確認と既存アカウントへの紐付け確認を通してください。

## 管理 CLI

```sh
fedimtx-bridge whois -config config.toml @user@host
# sub と associate 文（DB モード）

fedimtx-bridge associate -config config.toml @user@host @existing:server
# 初回ログイン前の事前割り当て（-send で管理部屋へ直接送る）

fedimtx-bridge oauth-delete -config config.toml @existing:server
# OAuth セッションの削除文（-send で管理部屋へ。紐付け自体は残ります）

fedimtx-bridge held -config config.toml list
# 保留ホストの一覧と承認（held approve <host>）

fedimtx-bridge revoke-sessions -config config.toml @user@host
# ブリッジセッションを無効化

fedimtx-bridge set-matrix-user -config config.toml @user@host @existing:server
fedimtx-bridge unlock -config config.toml @user@host
```

## 運用の注意

- **バックアップ**: 鍵ファイル一式と DB を別々に。特に `sub.key` の喪失は全員の紐づけ喪失です。cookie 鍵を替えると全セッションが切れます（盗難時の緊急手段になります）
- **署名鍵のローテーション**: 90 日ごとに新しい鍵を設定へ足します。置き換えられた鍵は 30 日 JWKS に残るので、その後に設定から外してください
- **DB モードのセッション**: 下流ログインのたびに 30 日のブリッジセッション Cookie を発行し、アカウント管理（`/account`）にだけ使います。アカウント追加は本人の上流認証から 60 分以内、外す・退会は 15 分以内でなければ再認証を求めます（`[session]` で変更可）。退会後に再登録しても退会前のセッションは復活しません
- **関門は作成時の一回限り**: 既に居る人へのアカウント追加には bot・作成日・件数の関門はかかりません（正規の移住と区別できないため）。代わりに、外したアカウントには既定 7 日の再登録冷却がかかります（同じ利用者へ戻す追加は免除、退会では冷却なし）
- **on_dead を有効化する前に**: 正規ドメイン（LOCAL_DOMAIN）と API ホスト（WEB_DOMAIN）が違う Mastodon の利用者は、再ログインで api_host が記録されるまで生存確認が届かないことがあります。lock / logout は対象者全員が一度再ログインしてから有効化してください
- **マイグレーションで止まったら**: localpart の重複や大小文字だけ違う acct が見つかると、勝手に統合・改名せず、重複を示して起動を止めます。手で解消してから再起動してください
- **上流予算**: 実際に上流へ出す分だけを数えます（既定 全体 32・ホストあたり 8、ノードごとの値）。キャッシュ済みサーバーへのログイン開始は上流 0 回で素通しになります。超過したらキューせず「混み合っています」と断ります

## 困ったとき

Tuwunel 側で `error sending request for url (https://auth.example.org/token)` が出ても、ブリッジ停止とは限りません。三点の突き合わせで切り分けます。

```sh
# サーバーから到達できるか（401 が返れば到達できています）
curl -sS -i -X POST https://auth.example.org/token \
  -H 'User-Agent: reqwest' -d 'grant_type=authorization_code' | head -n 5
# リバースプロキシにエラー時刻の POST が届いているか
grep -h 'POST /token' /var/log/nginx/*.log | tail -n 5
# ブリッジ側ログ（login のあとに token exchange が続くか）
journalctl -u fedimtx-bridge --since '-1 hour' --no-pager | tail -n 20
```

ブリッジは認可コード発行で `login acct=...`、交換成功で `token exchange client=...`、拒否で `token exchange refused error=...` を残します。`login` だけあって `token` が無ければ、交換はブリッジへ届く前に落ちています。

## 状態

実際に運用中の配備で使われていますが、まだ若い実装です。sqlite モードが一番実績があり、postgres の複数ノード運用は検証が薄いところがあります。仕様と実装の食い違いを見つけたら教えてください。

開発者向けの約束は [AGENTS.md](AGENTS.md) にあります。

## ライセンス

[MIT](LICENSE)

このレポジトリはえーあいを使っています。 ![AI Slop](https://img.shields.io/badge/AI%20Slop-100%25-yellow)
