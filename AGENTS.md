# AGENTS.md

開発者向けの約束。AI と人間の共用です。利用者向けの説明は [README.md](README.md)、仕様は [docs/spec.md](docs/spec.md) にあります。

## まず読むもの

- [docs/spec.md](docs/spec.md) — 仕様。挙動を変えたら版数を上げ、同じコミットで直します
- [config.example.toml](config.example.toml) — 設定の全項目。設定を足したらここにも書きます
- [README.md](README.md) — 利用者・運用者向け。運用手順が変わったら直します

文書では「正本」という言葉を使いません。「〜の内容が優先される」「〜にまとめる」のように、読んでそのまま分かる言い方にします。

## 構成

- `cmd/fedimtx-bridge` — CLI（serve / check / keygen / secretgen / 管理コマンド）
- `internal/oidc` — OIDC Provider 本体、画面、セッション、確認フロー
- `internal/account` — DB モードの人・アカウント束ね、Matrix 自己紐付け
- `internal/store` — sqlite / postgres、マイグレーション
- `internal/resolve` — 上流ホストの判定（fediprobe）、WebFinger、正規ドメインと API ホストの分離
- `internal/upstream` — MiAuth / Misskey OAuth2 / Mastodon
- `internal/liveness` — 生存確認と on_dead
- `internal/matrixadmin` — Tuwunel 管理 API、管理部屋への associate 送信と返信確認
- `internal/gate` / `internal/budget` — 新規作成の関門、上流へ出す量の天井
- `internal/netguard` — SSRF 対策（IP ピン留め、ゾーン付きアドレス拒否）
- `internal/identity` / `internal/keys` / `internal/seal` / `internal/config`

## 壊してはいけない約束

- **`sub` の作り方を変えない。** `HMAC-SHA256(sub 鍵, ホスト|上流内部 ID)` で、stateless と DB モードで同じ値になります。変えると全員の下流紐づけが切れます
- **stateless の挙動を DB 側の都合で変えない。** DB 側だけの修正で済むものは DB 側で閉じます
- **associate は返信を確認してから人の記録を作る。** 送信成功だけでは紐付け成功ではありません（既に連携があると管理部屋で拒否され、知らないうちに別アカウントへ着地します）。返信が確認できないときは記録を作らず、再試行できる画面に留めます
- **既に紐付いた Matrix アカウントへの追加では associate を送らない。** 記録済み Matrix ID が証明したアカウントと食い違う場合は、追加先を取り違えないよう拒否します
- **関門は新規作成時の一回限り。** 既に居る人への追加に bot・作成日・件数の関門を足さないでください（正規の移住と区別できません）。代わりに再登録冷却があり、追加先の人に従います
- **破壊的操作には本人の上流認証の鮮度が要ります。** 生存確認の時刻は本人の証明ではありません。数えないでください
- **秘密をログ・記録・コミットに出さない。** 鍵、トークン、パスワード、認可コード、client secret。`/token` のログは成功・拒否の別とエラー種別までです
- **上流へ出す量には天井があります。** 新しい上流呼び出しを足すときは、未認証で届く経路かどうかと、予算（`internal/budget`）を通すかどうかを考えてください。キャッシュ済みサーバーへのログイン開始は上流 0 回が約束です
- **SSRF 対策を緩めない。** `allow_private_hosts` は正確なホスト名の列挙だけです。ワイルドカードや帯域指定を足さないでください
- **画面の文言は短く。** 説明を増やす前に、消せないか考えてください。ダークモード（`prefers-color-scheme`）を壊さないこと

## テストと検証

```sh
gofmt -l .
go vet ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

- 新しい経路には、その経路を通らないと落ちるテストを付けます。前提（未紐付け、記録数が増えていない、associate が送られていない等）を先に assert してから結果を見ます
- 上限・関門・鮮度のような「守り」のテストは、守りを外すと落ちることを確かめてから完了と言います
- 実機確認はラボで行い、本番には触りません。ラボの記録は検証側の台帳に日付つきで残します
- 「確認した」と言うときは、確認経路が実物に届いているか（実画面・実投稿・オリジン直行など）を一言添えます

## 変更の進め方

- 仕様・設定例・README・テストを同じ変更で揃えます。どれか一つだけ古い状態を残さないこと
- コミットメッセージは日本語で、何をしたか分かるように書きます
- 依存を更新したら `go mod verify` と CI（check / race / govulncheck / 静的ビルド）を通します
- リリースはタグで切り、CI の成果物（linux/amd64・arm64 と sha256）を使います

## 名義

コミットは `okinjp <38905988+okinjp@users.noreply.github.com>` 名義で打ちます。AI が書いた変更も、責任を持つ運用者の代理としてこの名義に統一します。
