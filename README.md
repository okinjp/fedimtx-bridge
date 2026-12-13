# fedimtx-bridge

Misskey・Mastodon のアカウントで本人確認し、Matrix(Tuwunel)などの下流サービスへ OpenID Connect Provider として見せるブリッジ。

- 仕様: [docs/spec.md](docs/spec.md)
- 実装言語: Go
- 動作モード: stateless(DB なし)/ sqlite(単一ノード)/ postgres(複数ノード)
- ホスト判定と SSRF 対策は [fediprobe](https://gitlab.com/okin-jp-group/fediprobe) を使う

## 使い方(途中)

```sh
fedimtx-bridge keygen -out signing-2027-01.pem
fedimtx-bridge secretgen -out sub.key      # cookie.key・code.key も同様
fedimtx-bridge check -config config.toml
fedimtx-bridge serve -config config.toml   # DB モードでは起動時にマイグレーションと生存確認が始まる
fedimtx-bridge whois -config config.toml @user@host   # sub と associate 文(DB モード)
fedimtx-bridge associate -config config.toml @user@host @existing:server  # 初回ログイン前の事前割り当て(-send で管理部屋へ)
fedimtx-bridge oauth-delete -config config.toml @existing:server  # OAuth セッションの削除文(-send で管理部屋へ。紐付け自体は残る)
fedimtx-bridge held -config config.toml list         # 保留ホストの一覧と承認(held approve <host>)
fedimtx-bridge revoke-sessions -config config.toml @user@host  # ブリッジセッションを無効化
```

設定は [config.example.toml](config.example.toml) を参照。

DB モードの移行注意(仕様書4章・12章):

- Mastodon で正規ドメイン(LOCAL_DOMAIN)と API のホスト(WEB_DOMAIN)が違うサーバーの利用者は、api_host が記録される前の行が残っていると生存確認が正規ドメイン宛てになる。再ログインで直るので、on_dead(lock・logout)を有効化するのは対象者全員が一度再ログインしてからにする
- 起動時のマイグレーションで localpart の重複や大小文字だけ違う acct が見つかると、勝手に統合・改名せず、重複を示して起動を止める。手で解消してから再起動する
- DB モードでは下流ログインのたびに30日のブリッジセッション Cookie を発行し、アカウント管理(/account)に使う。アカウントの追加は本人の上流認証から60分以内、外す・退会は15分以内でなければ、連結済みアカウントでの再認証を求める(仕様書5章、`[session]` で変更可)。セッション Cookie の盗難が疑われるときは `revoke-sessions` でその人のセッションをすべて無効化できる。退会後に同じアカウントで再登録しても、退会前のセッションは復活しない
- ブリッジ本体は平文 HTTP で待ち受けるので、TLS 終端プロキシの後ろに置き、プロキシ側で HSTS を付けること(仕様書12章)
- 新規作成の関門(bot・作成日・件数・自動保留)は人の作成時の一回限りで、既に居る人へのアカウント追加にはかからない。代わりに、外したアカウントには既定7日の再登録冷却がかかる(新規登録と別の利用者への追加が止まる。同じ利用者へ戻す追加は免除、退会では冷却なし。`[gates] unlink_cooldown_days`、0 で無効。仕様書6章)
- DB モードで新しい人を作るログインでは、作成直前に「既存のアカウントはありませんか？」と確認します。既存アカウントでログインし直すと、今回のアカウントを紐付けるかその場で確認します。`[matrix]` の base_url・server_name・admin_token_file・admin_room_id が揃っていれば、既存 Matrix アカウントへもその場のフォームで自分で紐付けられます。既に Fediverse アカウントが紐づいた Matrix アカウントなら、今回のアカウントがその人へ追加されます(仕様書5章・11章)
- 上流へ同時に出す量には天井がある(既定 全体32・ホストあたり8、`[upstream]` で変更可、ノードごとの値)。数えるのは実際に上流へ出す分(WebFinger・探査・アプリ登録のキャッシュミスと、callback の上流確認)だけで、キャッシュ済みサーバーへのログイン開始は上流0回で素通しになる。超過したらキューせず「混み合っています」と断る。WebFinger の acct→ホスト対応はメモリに既定5分だけ保持し、アプリ登録に失敗したホストは最大30分の backoff、探査記録の無効化はホストあたり15分に1回まで(仕様書6章)

## 進み具合

- [x] M1 骨組み: 設定の読み込みと検証、署名鍵のローテーション(90日更新、旧鍵30日公開)、discovery・JWKS・revoke(常に {})
- [x] M2 OIDC 本体(stateless): /authorize・/token・/userinfo、暗号化 Cookie、自己完結の認可コードとアクセストークン、PKCE S256
- [x] M3 上流: MiAuth(権限ゼロ)・Misskey OAuth2・Mastodon、fediprobe による判定と SSRF 対策、上流トークンの revoke
- [x] M4 クレーム組み立てと濫用対策の関門(自動保留と管理者承認は DB モードとともに M5)
- [x] M5 sqlite / postgres: 束ね(/account で追加・解除・主アカウント変更・退会)、上流トークンの暗号化保存、生存確認、関門の件数制限と自動保留(保留ホストの承認操作は M6 の管理 CLI。それまでは held_hosts の approved_at を更新する)
- [x] M6 失効時の on_dead(lock・logout、復活で自動解除)と管理 CLI(whois・保留ホスト承認・set-matrix-user・unlock)。ラボ第三段階で lock・自動解除・logout・whois を実証済み
