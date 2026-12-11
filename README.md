# fedimtx-bridge

Misskey・Mastodon のアカウントで本人確認し、Matrix(Tuwunel)などの下流サービスへ OpenID Connect Provider として見せるブリッジ。

- 仕様: [docs/spec.md](docs/spec.md)
- 実装言語: Go
- 動作モード: stateless(DB なし)/ sqlite(単一ノード)/ postgres(複数ノード)
- ホスト判定と SSRF 対策は [fediprobe](https://gitlab.com/okin-jp-group/fediprobe) を使う

状態: 設計確定、実装着手前。
