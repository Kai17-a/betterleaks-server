# 検出例

`POST /v1/scan`（PII 検出あり）に送った入力と、実際に返った `redacted_content`。`<...>` は実際の値を伏せた表記、`↵` は改行。

## シークレット（形式）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| GitHub トークン | `トークンは<GitHubトークン>です` | `トークンは[REDACTED:github-pat]です` |
| Slack トークン | `SLACK_BOT_TOKEN=<Slackトークン>` | `SLACK_BOT_TOKEN=[REDACTED:slack-bot-token]` |
| Slack の Webhook URL | `通知先: <SlackのWebhook URL>` | `通知先: [REDACTED:slack-webhook-url]` |
| Stripe のシークレットキー | `STRIPE_SECRET_KEY=<Stripeキー>` | `[REDACTED:ORGANIZATION]_SECRET_KEY=[REDACTED:stripe-access-token]` |
| Google API キー | `GOOGLE_API_KEY=<Google APIキー>` | `GOOGLE_[REDACTED:generic-api-key]` |
| AWS アクセスキー ID とシークレットアクセスキー | `aws_access_key_id = <AWSアクセスキーID>↵aws_secret_access_key = <AWSシークレットアクセスキー>` | `aws_access_key_id = [REDACTED:aws-access-token]↵aws_[REDACTED:aws-secret-access-key]` |
| JWT | `Authorization: Bearer <JWT>` | `[REDACTED:LOCATION]: Bearer [REDACTED:jwt]` |
| パスワード入りの接続 URI | `接続先は postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/app です` | `接続先は [REDACTED:generic-credential-uri] です` |
| トークン入りの Git URL | `git clone https://taro:<GitHubトークン>@github.com/example/repo.git` | `git [REDACTED:PERSON]:[REDACTED:github-pat]/example/repo.git` |
| 設定ファイルのパスワード | `password = "Xk9vQ2mLp7Rt4Zs8"` | `[REDACTED:generic-password]` |
| base64 にしたトークン | `値は dG9rZW49Z2hwX3g5S2QyTG1RN3ZSdDRZcDhaczFXbjZCYzNIZjVKZzBBYTJFZQ== です` | `値は [REDACTED:github-pat] です` |

## シークレット（コード・設定・ログ）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| .env | `APP_ENV=production↵DATABASE_URL=mysql://root:Xk9vQ2mLp7Rt4Zs8@127.0.0.1:3306/app↵GITHUB_TOKEN=<GitHubトークン>↵DEBUG=false` | `APP_ENV=production↵DATABASE_URL=[REDACTED:generic-credential-uri]↵[REDACTED:ORGANIZATION]_TOKEN=[REDACTED:github-pat]↵DEBUG=false` |
| Python のコード | `import requests↵↵# 担当: 山田太郎 (taro@example.com)↵headers = {"Authorization": "token <GitHubトークン>"}↵requests.get("https://api.github.com/user", headers=headers)` | `import requests↵↵# 担当: [REDACTED:PERSON] ([REDACTED:EMAIL_ADDRESS])↵headers = {"Authorization": "token [REDACTED:github-pat]"}↵requests.get("https://api.github.com/user", headers=headers)` |
| curl コマンド | `curl -H "Authorization: Bearer <JWT>" https://api.example.com/v1/me` | `[REDACTED:curl-auth-header] https://api.example.com/v1/me` |
| YAML | `slack:↵  token: <Slackトークン>↵  channel: '#alerts'` | `slack:↵  token: [REDACTED:slack-bot-token]↵  channel: '[REDACTED:ORGANIZATION]'` |
| アクセスログ | `2026-12-16 10:00:00 INFO login ok user=taro@example.com ip=203.0.113.5` | `2026-12-16 10:00:00 INFO login ok [REDACTED:EMAIL_ADDRESS] ip=[REDACTED:IP_ADDRESS]` |
| JSON | `{"name": "山田太郎", "phone": "090-1234-5678", "email": "taro@example.com"}` | `{"name": "[REDACTED:PERSON]太郎", "phone": "[REDACTED:PHONE_NUMBER]", "email": "[REDACTED:EMAIL_ADDRESS]"}` |

## 個人情報（書き方の違い）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 電話番号（ハイフンなし） | `電話は09012345678です` | `電話は[REDACTED:PHONE_NUMBER]です` |
| 電話番号（括弧付き） | `代表 (03) 1234-5678` | `代表 [REDACTED:PHONE_NUMBER]` |
| 電話番号（国際表記） | `連絡先 +81-90-1234-5678` | `連絡先 [REDACTED:PHONE_NUMBER]` |
| 電話番号（全角） | `電話は０９０－１２３４－５６７８です` | `電話は[REDACTED:PHONE_NUMBER]です` |
| カード番号（空白区切り） | `カード: 4111 1111 1111 1111` | `カード: [REDACTED:CREDIT_CARD]` |
| カード番号（ハイフン区切り） | `カード: 4111-1111-1111-1111` | `カード: [REDACTED:CREDIT_CARD]` |
| マイナンバー（ハイフン区切り） | `マイナンバー 1234-5678-9018` | `マイナンバー [REDACTED:JP_MY_NUMBER]` |
| メールアドレス（サブドメイン） | `連絡は hanako.suzuki@mail.example.co.jp まで` | `連絡は [REDACTED:EMAIL_ADDRESS] まで` |
| 氏名（敬称なしで列挙） | `参加者：山田、佐藤、高橋` | `参加者：[REDACTED:PERSON]、[REDACTED:PERSON]、[REDACTED:PERSON]` |
| 氏名（フルネームを列挙） | `参加者：山田太郎、佐藤花子、高橋健一` | `参加者：[REDACTED:PERSON]、[REDACTED:PERSON]、[REDACTED:PERSON]` |
| 氏名（カタカナ） | `マイケル・ジョンソンさんから連絡がありました` | `[REDACTED:PERSON]さんから連絡がありました` |
| 氏名（ひらがな） | `たなかさんに送っておいて` | `[REDACTED:PERSON]さんに送っておいて` |
| 住所（番地まで） | `神奈川県横浜市中区山下町1-2-3` | `[REDACTED:LOCATION]` |
| 住所（建物名付き） | `大阪府大阪市北区梅田1-1-1 サンプルビル5階` | `[REDACTED:LOCATION]` |
| 住所（丁目・番・号） | `大阪府大阪市北区梅田1丁目1番1号` | `[REDACTED:LOCATION]` |
| 住所（条・丁目・番地） | `北海道札幌市中央区北1条西2丁目1番地` | `[REDACTED:LOCATION]` |
| 住所（全角数字） | `沖縄県那覇市泉崎１－２－２` | `[REDACTED:LOCATION]` |
| 住所（都道府県なし） | `千代田区丸の内1-1-1に移転しました` | `[REDACTED:LOCATION]に移転しました` |

## 文章

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| ビジネスメール | `お世話になっております。株式会社サンプル商事の鈴木一郎です。↵先日の件について、ご連絡は suzuki@example.co.jp または 03-1234-5678 までお願いいたします。` | `お世話になっております。[REDACTED:ORGANIZATION]の[REDACTED:PERSON]です。↵先日の件について、ご連絡は [REDACTED:EMAIL_ADDRESS] または [REDACTED:PHONE_NUMBER] までお願いいたします。` |
| 問い合わせ | `注文した商品が届きません。届け先は〒530-0001 大阪府大阪市北区梅田1-1-1、電話は06-1234-5678、名前は田中花子です。` | `注文した商品が届きません。届け先は[REDACTED:POSTAL_CODE] [REDACTED:LOCATION]、電話は[REDACTED:PHONE_NUMBER]、名前は[REDACTED:PERSON]です。` |
| 自己紹介 | `はじめまして、北海道札幌市出身の高橋健一と申します。趣味は登山です。` | `はじめまして、[REDACTED:LOCATION]出身の[REDACTED:PERSON]と申します。趣味は登山です。` |
| 議事録 | `日時：2026年12月16日 10:00〜11:00↵参加者：山田太郎、佐藤花子↵決定事項：リリースを来週に延期する` | `日時：2026年12月16日 10:00〜11:00↵[REDACTED:ORGANIZATION]者：[REDACTED:PERSON]、[REDACTED:PERSON]↵[REDACTED:PERSON]：リリースを来週に延期する` |
| チャット（口語） | `さっきの資料、鈴木さんにも送っといて！携帯は080-9876-5432だよ` | `さっきの資料、[REDACTED:PERSON]さんにも送っといて！携帯は[REDACTED:PHONE_NUMBER]だよ` |
| 医療・健康 | `患者の佐々木健太さん（45歳）は、高血圧の治療中です。` | `患者の[REDACTED:PERSON]さん（45歳）は、高血圧の治療中です。` |
| 障害報告 | `本番環境で <GitHubトークン> が漏えいした可能性があります。担当の山田太郎（090-1234-5678）がトークンを無効化しました。` | `本番環境で [REDACTED:github-pat] が漏えいした可能性があります。担当の[REDACTED:PERSON]（[REDACTED:PHONE_NUMBER]）がトークンを無効化しました。` |
| 引き継ぎメモ | `管理画面のログインIDは admin、パスワードは P@ssw0rd!2024 です。` | `管理画面のログインIDは admin、パスワードは P@ssw0rd!2024 です。` |
| 英語のメール | `Hi John, please send the invoice to jane.doe@example.com or call +1 415-555-0123. Thanks, Mike` | `Hi [REDACTED:PERSON], [REDACTED:ORGANIZATION] call [REDACTED:PHONE_NUMBER]. Thanks, [REDACTED:ORGANIZATION]` |
| 長めの文章 | `来月の展示会について共有します。会場は東京ビッグサイトで、当社からは営業部の山田太郎と開発部の佐藤花子が参加します。前日の搬入は午後3時からです。緊急時は山田の携帯（090-1234-5678）に連絡してください。なお、出展料の請求書は経理の鈴木（suzuki@example.co.jp）宛てに送ってください。` | `来月の展示会について共有します。会場は[REDACTED:LOCATION]で、当社からは[REDACTED:ORGANIZATION]の[REDACTED:PERSON]と開発部の[REDACTED:PERSON]が参加します。前日の搬入は午後3時からです。緊急時は[REDACTED:PERSON]の携帯（[REDACTED:PHONE_NUMBER]）に連絡してください。なお、出展料の請求書は経理の[REDACTED:ORGANIZATION]（[REDACTED:EMAIL_ADDRESS]）宛てに送ってください。` |

## 区切りのない文章（空白・読点・句点なし）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 氏名と電話番号 | `担当山田太郎電話09012345678` | `担当[REDACTED:PERSON]電話[REDACTED:PHONE_NUMBER]` |
| 氏名と電話番号（ハイフン付き） | `担当は山田太郎で電話は090-1234-5678です` | `担当は[REDACTED:PERSON]で電話は[REDACTED:PHONE_NUMBER]です` |
| メールアドレスの前後に日本語 | `連絡先taro@example.comまでお願いします` | `連絡先[REDACTED:EMAIL_ADDRESS]までお願いします` |
| 住所と氏名 | `東京都千代田区丸の内1-1-1山田太郎様` | `[REDACTED:LOCATION][REDACTED:PERSON]様` |
| 郵便番号と住所 | `〒100-0005東京都千代田区丸の内1-1-1` | `[REDACTED:POSTAL_CODE]` |
| 郵便番号（ハイフンなし）と住所 | `〒1000005東京都千代田区丸の内` | `[REDACTED:POSTAL_CODE]` |
| 氏名の列挙 | `参加者山田太郎佐藤花子高橋健一` | `参加者[REDACTED:PERSON]` |
| 敬称付きの氏名の列挙 | `鈴木様田中様佐藤様` | `[REDACTED:PERSON]様` |
| カード番号と有効期限 | `カード4111111111111111有効期限12/28` | `カード[REDACTED:CREDIT_CARD]有効期限12/28` |
| マイナンバー | `マイナンバー123456789018` | `マイナンバー[REDACTED:JP_MY_NUMBER]` |
| IP アドレス | `サーバー192.168.10.20に接続` | `サーバー[REDACTED:IP_ADDRESS]に接続` |
| 電話番号と内線 | `電話0312345678内線123` | `電話[REDACTED:PHONE_NUMBER]内線123` |
| 値の連続 | `山田太郎090-1234-5678taro@example.com東京都千代田区丸の内1-1-1` | `[REDACTED:PERSON][REDACTED:EMAIL_ADDRESS][REDACTED:LOCATION]` |
| IP アドレスと住所 | `ip192.168.10.20東京都渋谷区道玄坂1-2-3` | `ip[REDACTED:IP_ADDRESS][REDACTED:LOCATION]` |
| トークンと氏名 | `トークン<GitHubトークン>山田太郎` | `トークン[REDACTED:github-pat][REDACTED:PERSON]` |
| 接続 URI | `接続先postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/appです` | `接続先postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/appです` |
| キーと値 | `password=Xk9vQ2mLp7Rt4Zs8です` | `[REDACTED:generic-password]` |
| 改行のない設定 | `GITHUB_TOKEN=<GitHubトークン>DEBUG=trueAPP_ENV=production` | `GITHUB_TOKEN=[REDACTED:github-pat]DEBUG=trueAPP_ENV=production` |
| 長い文章 | `明日の会議には営業部の山田太郎さんと佐藤花子さんが参加します連絡は090-1234-5678まで資料はtaro@example.comに送ってください会場は大阪府大阪市北区梅田1-1-1です` | `明日の会議には[REDACTED:ORGANIZATION]の[REDACTED:PERSON]さんと[REDACTED:PERSON]さんが参加します連絡は[REDACTED:PHONE_NUMBER]まで資料は[REDACTED:EMAIL_ADDRESS]に送ってください会場は[REDACTED:LOCATION]です` |
| 英語（空白なし） | `PleasecontactJohnSmithattaro@example.com` | `[REDACTED:EMAIL_ADDRESS]` |

## `pii_categories: ["all"]` のときだけ対象

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 日付 | `2026年12月16日に送ります` | `[REDACTED:DATE_TIME]に送ります` |
| 生年月日 | `1990年1月1日生まれです` | `[REDACTED:DATE_TIME]生まれです` |
| URL | `資料は https://example.com/docs にあります` | `資料は [REDACTED:URL] にあります` |
| 国籍 | `日本人のメンバーです` | `[REDACTED:NRP]のメンバーです` |

## 普通の文章（個人情報なし）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 技術的な説明 | `このAPIはJSONを返します。タイムアウトは30秒です。` | `このAPIは[REDACTED:ORGANIZATION]を返します。タイムアウトは30秒です。` |
| 手順 | `まず設定画面を開き、次に保存ボタンを押してください。` | `まず設定画面を開き、次に保存ボタンを押してください。` |
| バージョン番号 | `v1.2.3 にアップデートしてください` | `v1.2.3 にアップデートしてください` |
| 数字の入った文 | `在庫は1234個、価格は5,000円です` | `在庫は1234個、価格は5,000円です` |
| 番号のない言及 | `電話番号は後で送ります` | `電話番号は後で送ります` |
| 日付 | `2026年12月16日に送ります` | `2026年12月16日に送ります` |
| URL | `資料は https://example.com/docs にあります` | `資料は https://example.com/docs にあります` |

## 固有名詞（個人情報ではないもの）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 都道府県名 | `北海道に旅行に行きました3日間` | `[REDACTED:LOCATION]に旅行に行きました3日間` |
| 都道府県名と市 | `神奈川県横浜市で開催される第3回大会` | `[REDACTED:LOCATION]で開催される第3回大会` |
| 地名（駅） | `東京駅で待ち合わせましょう` | `[REDACTED:LOCATION]で待ち合わせましょう` |
| 企業名 | `Googleの検索結果を確認してください` | `Googleの検索結果を確認してください` |
| 歴史上の人物 | `織田信長について調べています` | `[REDACTED:PERSON]について調べています` |
| 製品名 | `iPhoneとWindowsで動作確認しました` | `iPhoneとWindowsで動作確認しました` |

## 検出されないもの

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 文章で書いたパスワード | `パスワードは hunter2 です` | `パスワードは hunter2 です` |
| AWS アクセスキー ID だけ | `aws_access_key_id = <AWSアクセスキーID>` | `aws_access_key_id = <AWSアクセスキーID>` |
| マイナンバー（「マイナンバー」などの語がない） | `注文番号123456789018` | `注文番号123456789018` |
| 郵便番号の形の番号（「郵便番号」などの語がない） | `部品番号は100-0005です` | `部品番号は100-0005です` |
| チェックサムが合わないカード番号 | `カード番号は4111111111111112です` | `カード番号は4111111111111112です` |
| プレースホルダーのトークン | `GITHUB_TOKEN=your_token_here` | `GITHUB_TOKEN=your_token_here` |
