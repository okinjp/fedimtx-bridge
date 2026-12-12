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
fedimtx-bridge held -config config.toml list         # 保留ホストの一覧と承認(held approve <host>)
```

設定は [config.example.toml](config.example.toml) を参照。

DB モードの移行注意(仕様書4章・12章):

- Mastodon で正規ドメイン(LOCAL_DOMAIN)と API のホスト(WEB_DOMAIN)が違うサーバーの利用者は、api_host が記録される前の行が残っていると生存確認が正規ドメイン宛てになる。再ログインで直るので、on_dead(lock・logout)を有効化するのは対象者全員が一度再ログインしてからにする
- 起動時のマイグレーションで localpart の重複や大小文字だけ違う acct が見つかると、勝手に統合・改名せず、重複を示して起動を止める。手で解消してから再起動する

## 進み具合

- [x] M1 骨組み: 設定の読み込みと検証、署名鍵のローテーション(90日更新、旧鍵30日公開)、discovery・JWKS・revoke(常に {})
- [x] M2 OIDC 本体(stateless): /authorize・/token・/userinfo、暗号化 Cookie、自己完結の認可コードとアクセストークン、PKCE S256
- [x] M3 上流: MiAuth(権限ゼロ)・Misskey OAuth2・Mastodon、fediprobe による判定と SSRF 対策、上流トークンの revoke
- [x] M4 クレーム組み立てと濫用対策の関門(自動保留と管理者承認は DB モードとともに M5)
- [x] M5 sqlite / postgres: 束ね(/account で追加・解除・主アカウント変更・退会)、上流トークンの暗号化保存、生存確認、関門の件数制限と自動保留(保留ホストの承認操作は M6 の管理 CLI。それまでは held_hosts の approved_at を更新する)
- [x] M6 失効時の on_dead(lock・logout、復活で自動解除)と管理 CLI(whois・保留ホスト承認・set-matrix-user・unlock)。ラボ第三段階で lock・自動解除・logout・whois を実証済み
