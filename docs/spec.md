# Fediverse OIDC ブリッジ 仕様書 v1.7

2026-12-11 確定版(v1.2: Misskey・Mastodon・Tuwunel 2.1.0 のソース確認と上流トークン revoke 方針を反映。v1.3: stateless の関門と正規ホストの検証を追記。v1.4: 2026-12-12、M6 実装に合わせて on_dead の設定形・対象アカウントの決め方・管理 CLI を追記。v1.5: 2026-12-12、正規ホストと API ホストの分離保存、acct の大小文字を畳んだ判定、localpart の一意化を追記。v1.6: 2026-12-12、ブリッジセッションの存在と失効方針、破壊的操作の再認証、セッション世代と退会時の墓標を追記。v1.7: 2026-12-12、関門は新規作成時の一回限りであることと、外したアカウントの再登録冷却を追記)。経緯と実測の記録は fedi-oidc-bridge.md(追記ログ)にある。

## 1. 目的と範囲
- Misskey・Mastodon 系のアカウントで本人確認し、下流には普通の OpenID Connect Provider(OP)として見せる
- 主な下流は Tuwunel(fediu.casa)。ほかの OIDC クライアントも同じ仕組みでつなげる
- 範囲外: 上流 API 権限の受け渡し・代理(トークン委譲)、email の代用。将来の検討メモは追記ログに残す

## 2. 動作モード
| モード | 保存先 | 向き | 使えない機能 |
|---|---|---|---|
| stateless | なし | 単一ドメイン・小規模 | 複数アカウントの束ね、定期生存確認、失効時の lock・logout |
| sqlite | SQLite | 単一ノード | 複数ノード |
| postgres | PostgreSQL | 冗長・分散 | なし |

- アプリ本体はどのモードでもステートレス。状態は DB と設定ファイルにだけ置く
- モードを移っても sub は変わらない(4章)

## 3. 上流
### 方式の選択
- fediprobe でホストを判定し、次の順で選ぶ: MiAuth(権限ゼロ)> Misskey OAuth2 > Mastodon OAuth
- Misskey OAuth2 は空スコープを受け付けないため、MiAuth が無いサーバーでだけ使い read:account を求める

### 方式ごとの要点
- **MiAuth**: permission 空で発行。本人は miauth/check の user で確定。uuid はブリッジが生成し暗号化 Cookie に束縛、10分・一回限り。アプリ名にブリッジ名を明示
- **Misskey OAuth2**: client_id はブリッジの URL。そこにクライアント情報ページ(h-app と redirect_uri の link)を公開。PKCE 必須。本人は /api/i
- **Mastodon**: ホストごとに /api/v1/apps で登録してキャッシュ。invalid_client なら1回だけ再登録。スコープは profile、未対応のサーバーでは read:accounts。本人は verify_credentials

### 上流トークンの扱い
- stateless: ログイン直後に上流トークンを revoke し、保持しない
- sqlite / postgres: 1アカウントにつき1本を AES-GCM で暗号化して保持。鍵は DB と別ファイル。再ログイン時は旧トークンを revoke
- 上流スコープは常に最小で固定し、下流のスコープでは変えない

## 4. 識別子
### 上流アカウントの識別
- キーは (正規ホスト, 上流内部 ID)。Misskey は user.id、Mastodon は account.id
- website クレーム: Mastodon は fields[] のうち verified_at が null でない最初のもの。value は HTML なので a 要素の href を取る(source.fields には生の値がある)。Misskey は verifiedLinks(URL 文字列の配列、詳細ユーザー情報に含まれる)の先頭
- 正規ホストは WebFinger の subject のホスト(Mastodon の LOCAL_DOMAIN 側)。小文字化と punycode 化
  - ログイン後にサーバーの WebFinger で subject を引き、サーバーと違うドメインなら、そのドメインの WebFinger がこのサーバーを指すことを確かめる(往復しなければ拒否。他ドメインの名乗りを防ぐ)。Misskey はサーバーのホスト
  - 一時的な失敗(429・5xx・接続失敗)ではサーバーのホストに逃がさずログインを断る(同じ人に別の sub ができるため)
- ログイン時に acct が一致しても内部 ID が違えば別人として拒否し、管理者に通知(ドメイン再取得による乗っ取り対策)。acct の判定は英字の大小文字を畳んで行う(`Okin@host` と `okin@host` は同じ acct)。保存する acct・username の表記自体は上流のまま変えない
- DB モードでは、正規ホストと API のあるホスト(Mastodon の WEB_DOMAIN 側)を分けて保存する(`upstream_accounts.api_host`、同じなら空)。正規ホストが確定する時点で確定させ、生存確認と上流トークンの revoke は API ホスト宛てに行う。stateless の revoke は正規ホスト確定より前にサーバー宛てに行うので、この分離の影響を受けない
  - 移行注意: api_host を記録していなかった頃の行は、次回のログインで上書きされて直る(そのログインでの旧トークン revoke も API ホスト宛てになる)。直るまでは生存確認が正規ドメイン宛てになり、届かない場合は保留から猶予期間後に死亡扱いになりうる。on_dead(lock・logout)を有効化するのは、対象者全員が一度再ログインしてからにすること

### sub
- 人単位の不透明 ID。新しい人を作る時の sub = HMAC(sub 用の鍵, 正規ホスト | 上流内部 ID) を、その人の最初のアカウントから作る
- DB モードでは保存し、以後アカウントの追加・解除・primary 変更があっても変えない
- stateless では毎回同じ式で計算する。この一致によりモード移行で Tuwunel の紐づけが切れない
- 一度使った sub は再利用しない
- sub 用の鍵は失うと全員の紐づけが切れるため、署名鍵とは別に厳重に保管しバックアップする

## 5. 複数アカウントの束ね(DB モードのみ)
- 2つ目以降の追加はブリッジにログイン済みの時だけ。本人の確認が新しいうちに、追加するアカウントの制御も証明できた時に連結
- 1つの上流アカウントは1人にだけ所属
- primary は変更できる。ただし Matrix の localpart は変わらない
- 最後の1つは外せない。外したアカウントには再登録冷却がかかる(6章)。同じ人へ戻す追加はすぐにできる
- 有効性: 有効なホスト上の生きている上流アカウントが1つ以上ある限り有効。死亡・凍結・拒否リストのホストのアカウントは数えない
- 引越し(Move)やドメイン変更には追従しない。旧アカウントは死亡扱いになり、新アカウントは本人が追加して紐づける
- 本人による退会: 上流トークンを revoke してデータを削除(退会時の墓標は下記)

### ブリッジセッションと再認証
- DB モードでは、下流ログインのたびにブリッジセッションを暗号化 Cookie(`__Host-` 付き、HttpOnly、SameSite=Lax)で発行する。寿命は発行から30日で、アカウント管理(/account の閲覧・追加・解除・primary 変更・退会)にだけ使う。下流ログインの代わりにはならない(下流ログインは毎回上流で確認する)。stateless にはセッションが無く、アカウント管理もできない
- セッションには「最後に本人が上流で認証した時刻」を持たせる。下流ログイン直後はその時刻が新しいので、再認証なしでアカウント管理ができる。生存確認(8章)の時刻は使わない(アカウントの存在の証明であって、本人が居る証明ではない)
- 破壊的操作には鮮度を求める。アカウントの追加を始める時点で60分以内、アカウントを外す・退会は15分以内に本人が上流認証していなければ、連結済みアカウントでの再認証を要求する(設定 `[session] link_fresh_minutes` / `destructive_fresh_minutes`、既定は上記)。primary 変更と閲覧には求めない
- 再認証は既存の上流認証フローを再利用する。再認証したアカウントがその人の連結済みアカウントであることを確かめ、別人のアカウントでは通らない(そのとき発行された上流トークンは保持せず revoke する)。成功したらセッションの認証時刻を更新し(セッション自体も再発行される)、操作は本人がもう一度行う。追加したアカウントの証明では認証時刻を更新しない(盗まれたセッションが自分のアカウントを足して、その鮮度で本人のアカウントを外せてしまうため)
- セッションには人の世代番号も持たせる。/account の利用時は Cookie の期限だけでなく、DB の現在の世代と一致することを確かめる。世代が進めば、期限内のセッションも即座に無効になる
- 退会時は、sub と世代番号と退会時刻だけの墓標を90日残す(セッションの30日より長く、ノード間の時計のずれにも余裕を持たせる)。同じ最初のアカウントで再登録すると sub は同じ値に戻るが、世代は墓標より先に進むので、退会前に発行されたセッションが復活することはない。期限を過ぎた墓標は、人の作成・退会のついでに掃除する。その頃には守っていたセッションも期限切れになっている
- セッションが盗まれた疑いがあるときは、管理 CLI `revoke-sessions @user@host` で世代を進め、その人のブリッジセッションをすべて無効化する。本人は次回の下流ログインで新しいセッションを得る。Matrix 側のセッションには触らない(そちらは on_dead の lock・logout が受け持つ)
- アップグレード注意: 世代と認証時刻を持たない頃のセッション Cookie は、世代が一致しないため無効になる。再ログインで新しいセッションが発行される

## 6. 対象サーバーと濫用対策
- mode = open | allowlist(既定 open)。拒否リストは常に有効。対象サーバーの方針はログイン・追加・再認証のすべてにかかる
- 新規作成の関門(すべて設定可、0 で無制限、個別に無効化可)
  - bot アカウントは拒否
  - 上流アカウント作成から7日未満は拒否
  - ホストあたり 3件/日、全体 30件/時
  - 超えたホストは自動保留し、管理者が承認
- 関門は新規作成時の一回限り。既に居る人へのアカウント追加(Link)には bot・作成日・件数制限・自動保留の関門をかけない。正規の引越しで新しいアカウントを足す操作と、濫用のために足す操作は見分けがつかず、ブリッジは上流アカウントの質を保証しない(2026-12-12 ユーザー判断)。追加にかかるのは対象サーバーの方針と、下記の再登録冷却だけ
- 外したアカウントの再登録冷却(DB モードのみ。設定 `[gates] unlink_cooldown_days`、既定7日、0 で無効)
  - アカウントを外すと墓標を残し、冷却期間の間、そのアカウントは新規の人を作れず、別の人への追加もできない。アカウントが人から人へ渡り歩く速度を落とすため
  - 同じ人へ戻す再追加は免除する(間違えて外したときに戻せるように)
  - 退会では冷却をかけない(意図が違う)。退会した人のアカウントはすぐ再登録できる。ただし退会時のセッション世代の墓標(5章)は残る。また、外したアカウントの元の人が退会しても、そのアカウントの冷却は消えない
  - 墓標は識別子ハッシュ・外した時刻・元の人(sub)だけを持つ。ハッシュは sub 用の鍵で HMAC を取り、用途を示す接頭辞を付けて sub 自体とは違う値にする。鍵が無ければハッシュからアカウントは分からず、候補のアカウントと鍵があれば照合できる点は sub と同じ。期限を過ぎた墓標は、冷却の判定のついでに掃除する。冷却を無効(0)にした場合は墓標を残さない
  - アカウントが再び連結されたら墓標は消す。古い墓標が残って、その人の退会が冷却になってしまうことを防ぐため
- レート制限カウンタは消えても困らないキャッシュ扱い(ノード内メモリ、任意で共有)
- stateless は新規と再ログインを見分けられないので、毎回のログインに対象サーバーの方針・bot・作成日だけをかける。件数制限と自動保留と再登録冷却は DB モードだけ(2026-12-11 ユーザー確認)

## 7. SSRF 対策
- https・443 番のみ
- 名前解決後、プライベート・ループバック・リンクローカル・CGNAT・ULA を拒否し、その IP に固定して接続
- リダイレクトは3回まで、毎回同じ検査
- タイムアウト10秒、応答1MB上限
- 例外: 設定 `[servers] allow_private_hosts` に正確なホスト名を列挙したホストだけ、私設アドレスへの接続を許す(私設ネットワーク上のラボ実証用)。既定は空で、現行どおりすべて拒否。ワイルドカードは使えない
  - これはそのホストについて SSRF 対策を外すことであり、危険を伴う。列挙したホストが攻撃者に乗っ取られたり、そのホスト名が私設ネットワーク内の別の機器を指すようになったりすれば、ブリッジはそこへ接続する。本番では空のままにし、ラボなど閉じた環境でのみ、必要なホストだけを列挙すること
  - 許可はホスト名ごとで、一括ではない。判定は接続ごとの dialer で行うため、リダイレクト先・WebFinger の委譲先・OAuth エンドポイントが列挙外のホストであれば、そちらが私設アドレスに解決する限り拒否される。fediprobe の一括 `AllowPrivate` は使わず、判定はブリッジ側で保証する

## 8. 生存確認
### stateless
- ログイン時だけ。上流の認証が通らなければ拒否

### sqlite / postgres
- 1日1回にジッターを足して実施。ホスト単位で直列、レート制限付き
- 複数ノードではアカウント ID のハッシュで割り当てるか SKIP LOCKED で分配
- 判定
  - 成功: プロフィールを更新
  - 429・5xx・接続失敗: 保留(ホスト障害はアカウント消滅ではない)
  - 401: 連携切れ。即停止せず、次回ログインで再取得
  - 凍結・削除・追悼: 死亡扱い
  - ホストの長期不通: 猶予期間の後に死亡扱い
- Misskey(ソース確認済み、misskey-dev 2026.12.0 開発版。HTTP ステータスはフォークで違うので error.code で判定)
  - /api/i を保持トークンで呼ぶ。凍結の検査は権限の検査より先に走る
  - PERMISSION_DENIED(権限ゼロの MiAuth)または 200(OAuth2 の read:account)= 生存
  - YOUR_ACCOUNT_SUSPENDED = 凍結
  - 401 AUTHENTICATION_FAILED = トークン消滅。公開 users/show を userId で引き、見つかれば連携切れ(保留)、NO_SUCH_USER なら死亡(削除。トークン失効後に凍結された場合も同じ応答なので、理由は deleted として記録)
  - 削除処理は非同期で、ジョブ完了までは isDeleted のままトークンが通る。次回の確認で 401 になって拾える
  - 追悼の概念は無い
- Mastodon(ソース確認済み、5.1.0 開発版)
  - verify_credentials?allow_nonfunctional=true を呼ぶ(5.0.0 以降で有効、古いサーバーは無視するだけ)
  - 200: state.functional が false なら state.error_code で判定。memorial = 死亡、login_disabled = 凍結扱い、pending_* と 2fa_required = 保留
  - 401 = 連携切れ
  - 403 "Your login is currently disabled" = 凍結か削除(allow_nonfunctional でも区別できない)。トークン無しの公開 accounts/lookup で判定: suspended:true = 凍結、memorial:true = 追悼、404 = 削除
  - lookup も 401 になるサーバー(DISALLOW_UNAUTHENTICATED_API_ACCESS、制限連合モード)では理由不明の死亡として凍結扱い(解除されうる側に寄せる)
- ブリッジへのログイン前の画面に「定期的に存在確認する」旨を表示

## 9. 失効時の Matrix 側の動作
- Tuwunel はログイン後に上流を再確認しない(ソース確認済み)。既存セッションはブリッジ側の失効だけでは止まらない
- 既定: 再ログインと SSO 再認証を拒否するだけ。既存の Matrix セッションには触らない
- オプション on_dead(理由別に suspended / deleted / host_gone)
  - none: 既定(2026-12-11 ユーザー決定。lock は選べるだけ)
  - lock: アカウントをロック(MSC3939)。全セッションが 401 になり、ログインも拒否される。解除すれば元に戻る。上流が復活したら自動で解除
  - logout: 全デバイスをログアウト(Synapse 互換管理 API で一覧と一括削除)
- lock・logout は Tuwunel の管理 HTTP API を管理者ユーザーのアクセストークンで呼ぶ。管理ルームのボットは不要
  - lock: `PUT /_matrix/client/v1/admin/lock/{userId}` に `{"locked": true|false}`(MSC3939、MSC4323 のエンドポイント)
  - logout: `GET /_synapse/admin/v2/users/{userId}/devices` で一覧し、`POST .../delete_devices` で一括削除
  - 管理者トークンはファイルで渡す(`[matrix] admin_token_file`)。リダイレクトは追わない(トークンを他ホストへ漏らさない)
- サーバー管理者のアカウントはロックできない
  - ブリッジ側でも対象にしない: `[matrix] admin_user_id` と `protect` の列挙に加え、呼ぶ前に `GET /_synapse/admin/v1/users/{userId}/admin` で管理者か確かめる(このエンドポイントが無いサーバーでは列挙とサーバー側の拒否に頼る)。確認自体が失敗したら、その回は実行せず後で再試行する
- アカウント無効化(deactivate)は取り消せないので選択肢に入れない。設定に書くと起動時に拒否する
- stateless では使えない。設定すると起動時に拒否する
- 設定は `[on_dead]` に理由ごとの値、接続先は `[matrix]`(base_url・server_name・admin_token_file)。追悼(memorial)は deleted の設定に従う
- 対象の Matrix アカウントは `@<localpart>:<server_name>`。既存アカウントを associate で紐づけた場合はブリッジからは分からないので、管理 CLI `set-matrix-user @user@host @mxid:server` で記録する
- 判定は「その人の有効なアカウントが1つも無い」ことが条件(5章)。理由が複数あるときは強い方(lock > logout > none)を採る。生きているアカウントが1つでもあれば何もしない
- logout は1回の死亡につき1回だけ。復活で記録を消し、次の死亡でまた実行する。lock はブリッジが掛けたものだけを記録し、復活時(ログイン・追加・生存確認のいずれでも)に自動で解除する。管理者が手で掛けたロックは解除しない。退会時もブリッジのロックは外す
- 既定 none のときは既存セッションに触らない。ただし以前の設定でブリッジが掛けたロックが残っていれば、それだけは外す
- 呼び出しに失敗したら記録を変えず、次の生存確認・ログイン・1時間ごとの突き合わせで再試行する。対象アカウントが Matrix 側に無い(404)場合は「掛けるものが無い」として記録し、無限に再試行しない(set-matrix-user で記録を消せる)

## 10. OIDC Provider
### エンドポイント
- /.well-known/openid-configuration、/jwks
- /authorize: ハンドルかホストを入力、login_hint 可
- /callback/{miauth|misskey-oauth2|mastodon}
- /token: authorization_code のみ
- /userinfo
- /client: Misskey OAuth2 用のクライアント情報ページ
- /account: アカウント管理(DB モードのみ。追加・解除・primary 変更・退会・再認証。5章)

### 方式
- 署名は RS256。鍵は90日ごとに更新し、旧鍵は30日 JWKS に残す
- PKCE は S256 必須。state・nonce を検証
- redirect_uri は完全一致。クライアントは設定ファイルで静的に登録
- 登録済みクライアントには同意画面を出さない(上流の認可画面と入力画面で足りる。同意の記録も不要)
- 認可途中の情報(下流の state・nonce・PKCE、上流の PKCE 検証子、MiAuth の uuid)は暗号化 Cookie、10分
- 認可コードは暗号化した自己完結トークン、60秒。一回限りは PKCE で実質担保し、厳密にしたい時だけ共有リプレイキャッシュを有効化
- id_token は5分。アクセストークンはクレームを内包した短命の署名付き JWT で、UserInfo も状態を持たない
- refresh token は出さない
- revocation_endpoint を discovery に載せる。Tuwunel はフォームの client_id・client_secret と Bearer のアクセストークンで呼び、応答を JSON として読むので、常に {} を返す(アクセストークンは自己完結なので実際の失効は無い)

### Tuwunel との互換で必須の点(ソース確認済み)
- クレームは UserInfo から読まれる。username・name・picture は UserInfo に必ず入れる
- トークン要求は client_secret_post。PKCE S256 は常に送られる
- id_token の署名は検証されないが iss・aud・azp・exp・iat・nonce は検査される

### スコープとクレーム
| スコープ | クレーム |
|---|---|
| openid | sub(id_token は iss・aud・sub・nonce・auth_time 中心で最小) |
| profile | name、nickname、preferred_username(user@host)、profile、picture、website、updated_at |
| fediverse(独自) | acct、host、actor_uri、software、bot、locked |

- name が空なら username で補い、カスタム絵文字(:xxx:)は除いて返す
- website は本人確認済みリンクの先頭のみ
- updated_at は Misskey は updatedAt、Mastodon はブリッジが変化を観測した時刻
- 既定オフ(設定で有効化): birthdate(Misskey の誕生日。詳細ユーザー情報として誰にでも公開される値)、locale(取れる場合のみ)
- 非対応: email・phone・address・gender・zoneinfo。要求されても返さないだけ
- 未知のスコープは無視。fediverse:* の名前空間は将来用に予約
- Tuwunel は表示名・アイコンを新規作成時にしか取り込まない。後追い同期は v1 では行わない(将来は管理 API で更新できる)
- claims リクエストパラメータは無視
- 値は直近のログインか生存確認で取ったもの

## 11. Tuwunel 側の設定
```toml
[[global.identity_provider]]
brand = "Fediverse"
client_id = "fedi-bridge"            # 変更不可
issuer_url = "https://<ブリッジ>"     # 変更不可
scope = ["openid", "profile"]
trusted = false                       # true は乗っ取りにつながるので禁止
registration = true
userid_claims = ["username"]
unique_id_fallbacks = false
# callback: /_tuwunel/sso/callback/fedi-bridge(2.1.0 以降、プロキシで /_tuwunel/ を通す)
```

### localpart
- ブリッジが username クレームで Matrix 用の localpart を渡す
- 既定テンプレートは `{user}={host}`(例 @okin_p=mi.okin-jp.net:fediu.casa)
- ホストごとにテンプレートを変えられる。素の `{user}` は1ホストまで(起動時に検査)
- テンプレートの変更は新規作成にだけ効く。小文字化し、Matrix で使えない文字は置き換える
- DB モードでは localpart は人ごとに一意。置き換えで別の人の localpart と衝突したら、拒否せず `-2`、`-3`、… と接尾辞を付けて一意になるまで進める(既に `-2` で終わる localpart があれば飛ばす)。一度決まった localpart は変わらない。stateless は保存が無いので接尾辞は付かない

### 既存 Matrix アカウントとの紐づけ
- `!admin query oauth associate fedi-bridge @user:fediu.casa --claim sub=<sub>`(承認は24時間・メモリ保持・1回の利用で消費)
- ブリッジの管理 CLI `whois @user@host` が sub を出し、associate 文をそのまま出力する
  - 文中の Matrix ユーザーは、引数で既存アカウントを指定すればそれ、無ければ `@<localpart>:<server_name>`。クライアント ID は設定に1つだけならそれ、複数なら `-client` で指定
  - 管理 CLI は DB モード専用(記録が無い stateless では引けない)。ほかに `held list` / `held approve <host>`(6章の保留ホスト承認)、`set-matrix-user`(9章の対象記録)、`unlock @user@host`(ブリッジのロックを手で外す)、`revoke-sessions @user@host`(5章のセッション世代を進めてブリッジセッションを無効化する)がある。`whois` は現在のセッション世代も表示する

## 12. 保存データ
### DB(sqlite / postgres)
- persons: sub、作成日時、状態、localpart(一意)、primary、対象 Matrix ユーザー ID(任意)、ブリッジが掛けたロックと logout の記録(9章)、セッション世代(5章)
- person_tombstones: 退会した人の sub、退会時点のセッション世代、退会時刻。90日保持し、期限を過ぎたら人の作成・退会のついでに削除する(5章)。acct やプロフィールは残さない
- unlinked_accounts: 外したアカウントの再登録冷却の墓標(6章)。識別子ハッシュ(sub 用の鍵による HMAC、用途接頭辞付きで sub とは別の値)、元の人の sub、外した時刻。冷却期間(`[gates] unlink_cooldown_days`、既定7日)を過ぎたら判定のついでに削除し、アカウントが再び連結されたらその時点で消す。acct・ホスト・内部 ID そのものは残さない。冷却を無効にした場合は残さない
- upstream_accounts: (正規ホスト, 内部 ID) 一意、person、acct(大小文字を畳んで一意)、API ホスト(4章)、暗号化トークン、生存確認の列(最終成功、失敗回数、猶予開始、死亡フラグ)
- ブリッジセッション自体は DB に保存しない。sub・世代・最後に本人が上流認証した時刻を暗号化 Cookie に入れて本人のブラウザに置き、30日で期限切れになる(5章)
- マイグレーションで一意制約を足すとき、既存データに重複(localpart の重複、大小文字だけ違う acct)がある場合は、どちらを残すか勝手に決めず、重複の内容を示して起動を止める。データは変更されず、版も進まない。管理者が手で重複を解消してから再起動すると進む
- mastodon_apps: ホスト、client_id、secret(消えても再登録できるキャッシュ)
- 保留ホスト(濫用対策の自動保留)

### 設定ファイル(全ノードに配布)
- 署名鍵、Cookie・コード用の暗号鍵、sub 用の鍵、上流トークン用の暗号鍵
- クライアント登録、許可・拒否リスト、関門の設定、localpart テンプレート、on_dead、Matrix 管理者トークンのファイル

### 運用
- 鍵は DB と別ファイル・別バックアップ
- 監査ログ(ログイン・リンク・停止)は90日保持。stateless では標準出力に出す
- 保持データの説明を公開する
- ブリッジ本体は平文 HTTP で待ち受ける前提で、TLS は前段のプロキシで終端する。プロキシ側で issuer の https を受け、http からのリダイレクトと HSTS(Strict-Transport-Security)の付与を行うこと。Cookie は Secure 属性と `__Host-` 接頭辞を前提にしているので、プロキシが https を素通ししない構成ではログインが成立しない
- Cookie 鍵(cookie_key_file)のローテーションは緊急失効手段になる。鍵を差し替えると、発行済みのブリッジセッションと進行中のログイン Cookie がすべて開けなくなり、全員が再ログインになる。特定の人のセッションだけを止める場合は世代更新(`revoke-sessions`、5章)を使う

## 13. 信頼モデル
- 上流サーバーの管理者は配下のユーザーになりすませる。重要な用途では allowlist モードを勧める
- ブリッジの sub 用の鍵と署名鍵が漏れると全員のなりすましが可能になる

## 14. 実装
- Go(2026-12-11 17:45 確定。Rust・Zig・TypeScript・Elixir と比較のうえ。設計が明確なので必要なら後で移植できる)。DB は PostgreSQL と SQLite、stateless は DB なし
- fediprobe を判定と SSRF 対策に使う

## 15. 実装前の確認事項
- 確認済み(Misskey main a999470): 凍結は YOUR_ACCOUNT_SUSPENDED で見分けられる、OAuth2 トークンも i/revoke-token(2026.9.0 以降)で失効できる、誕生日は公開、確認済みリンクは verifiedLinks、ugcVisibilityForVisitor でも users/show は閉じない
- 確認済み(Mastodon main d87c4aa): 凍結の見分け方、確認済みリンクの形、非ログイン参照の制限
- 確認済み(Tuwunel main 1df609f、v2.1.0 タグでも同じ): 上流の再確認なし、プロフィールは初回のみ、ロック・デバイス削除の管理 API あり
- 上流トークンの revoke は「必ず試みる、失敗してもログインは止めない」(2026-12-11 17:24 決定)
  - 理由: 権限ゼロの MiAuth トークンでも、requireCredential:false の API(notes/show、users/notes など)では本人として扱われ、本人に見える鍵ノート等が読める。期限も無い
  - stateless: ログイン直後に revoke。i/revoke-token が無い(Misskey 2026.9.0 未満)・失敗した場合はトークンを捨て、完了画面に「上流の連携アプリ一覧から削除できます」と表示。古いサーバーの拒否はしない
  - DB モード: 再ログインで新トークンを得たとき旧トークンを revoke(失敗は記録だけ)
  - Mastodon は /oauth/revoke を使う
- 残り
  - なし(Cheripia での凍結応答の実測はスキップ、2026-12-11 決定。判定は error.code で行うので差は吸収できる見込み)
