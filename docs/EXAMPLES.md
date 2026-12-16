# 検出例

**※値はダミー値です。**

`POST /v1/scan`（PII 検出あり、`-pii-categories` は指定なし）に送った入力と、実際に返った `redacted_content`。`<...>` は GitHub に push できないため伏せた値、`↵` は改行。

## シークレット（形式）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| GitHub トークン | `トークンはghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Eeです` | `トークンは[REDACTED:github-pat]です` |
| Slack トークン | `SLACK_BOT_TOKEN=<Slackトークン>` | `SLACK_BOT_TOKEN=[REDACTED:slack-bot-token]` |
| Slack の Webhook URL | `通知先: <SlackのWebhook URL>` | `通知先: [REDACTED:slack-webhook-url]` |
| Stripe のシークレットキー | `STRIPE_SECRET_KEY=<Stripeキー>` | `[REDACTED:ORGANIZATION]_SECRET_KEY=[REDACTED:stripe-access-token]` |
| Google API キー | `GOOGLE_API_KEY=AIzaSyB9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0A` | `GOOGLE_[REDACTED:generic-api-key]` |
| AWS アクセスキー ID とシークレットアクセスキー | `aws_access_key_id = <AWSアクセスキーID>↵aws_secret_access_key = <AWSシークレットアクセスキー>` | `aws_access_key_id = [REDACTED:aws-access-token]↵aws_[REDACTED:aws-secret-access-key]` |
| JWT | `Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6InRhcm8iLCJpYXQiOjE3NjUwMDAwMDB9.Xk9vQ2mLp7Rt4Zs8Yb3Nc6Hf1Jg5Aa0Ee2RdWq7Tu4` | `[REDACTED:LOCATION]: Bearer [REDACTED:jwt]` |
| パスワード入りの接続 URI | `接続先は postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/app です` | `接続先は [REDACTED:generic-credential-uri] です` |
| トークン入りの Git URL | `git clone https://taro:ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee@github.com/example/repo.git` | `git [REDACTED:PERSON]:[REDACTED:github-pat]/example/repo.git` |
| 設定ファイルのパスワード | `password = "Xk9vQ2mLp7Rt4Zs8"` | `[REDACTED:generic-password]` |
| base64 にしたトークン | `値は dG9rZW49Z2hwX3g5S2QyTG1RN3ZSdDRZcDhaczFXbjZCYzNIZjVKZzBBYTJFZQ== です` | `値は [REDACTED:github-pat] です` |

## シークレット（コード・設定・ログ）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| .env | `APP_ENV=production↵DATABASE_URL=mysql://root:Xk9vQ2mLp7Rt4Zs8@127.0.0.1:3306/app↵GITHUB_TOKEN=ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee↵DEBUG=false` | `APP_ENV=production↵DATABASE_URL=[REDACTED:generic-credential-uri]↵GITHUB_TOKEN=[REDACTED:github-pat]↵DEBUG=false` |
| Python のコード | `import requests↵↵# 担当: 山田太郎 (taro@example.com)↵headers = {"Authorization": "token ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee"}↵requests.get("https://api.github.com/user", headers=headers)` | `import requests↵↵# 担当: [REDACTED:PERSON] ([REDACTED:EMAIL_ADDRESS])↵headers = {"Authorization": "token [REDACTED:github-pat]"}↵requests.get("https://api.github.com/user", headers=headers)` |
| curl コマンド | `curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6InRhcm8iLCJpYXQiOjE3NjUwMDAwMDB9.Xk9vQ2mLp7Rt4Zs8Yb3Nc6Hf1Jg5Aa0Ee2RdWq7Tu4" https://api.example.com/v1/me` | `[REDACTED:curl-auth-header] https://api.example.com/v1/me` |
| YAML | `slack:↵  token: <Slackトークン>↵  channel: '#alerts'` | `slack:↵  token: [REDACTED:slack-bot-token]↵  channel: '[REDACTED:ORGANIZATION]'` |
| アクセスログ | `2026-12-16 10:00:00 INFO login ok user=taro@example.com ip=203.0.113.5` | `2026-12-16 10:00:00 INFO login ok [REDACTED:EMAIL_ADDRESS] ip=[REDACTED:IP_ADDRESS]` |
| JSON | `{"name": "山田太郎", "phone": "090-1234-5678", "email": "taro@example.com"}` | `{"name": "[REDACTED:PERSON]", "phone": "[REDACTED:PHONE_NUMBER]", "email": "[REDACTED:EMAIL_ADDRESS]"}` |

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

## 日本の公的番号

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| マイナンバー | `マイナンバーは123456789018です` | `マイナンバーは[REDACTED:JP_MY_NUMBER]です` |
| 運転免許証番号 | `運転免許証番号は123456789012です` | `運転免許証番号は[REDACTED:JP_DRIVER_LICENSE]です` |
| 旅券番号 | `パスポート番号はTK1234567です` | `パスポート番号は[REDACTED:JP_PASSPORT]です` |
| 基礎年金番号 | `基礎年金番号は1234-567890です` | `基礎年金番号は[REDACTED:JP_PENSION_NUMBER]です` |
| 在留カード番号 | `在留カード番号はAB12345678CDです` | `在留カード番号は[REDACTED:JP_RESIDENCE_CARD]です` |
| 住民票コード | `住民票コードは12345678901です` | `住民票コードは[REDACTED:JP_RESIDENT_CODE]です` |
| 雇用保険被保険者番号 | `雇用保険被保険者番号は1234-567890-1です` | `雇用保険被保険者番号は[REDACTED:JP_EMPLOYMENT_INSURANCE]です` |
| 健康保険証 | `保険証 記号12 番号345 保険者番号06123456` | `保険証 記号[REDACTED:JP_HEALTH_INSURANCE] 番号[REDACTED:JP_HEALTH_INSURANCE] 保険者番号[REDACTED:JP_HEALTH_INSURANCE]` |
| 銀行口座 | `口座は三菱UFJ銀行 渋谷支店 普通 1234567です` | `口座は[REDACTED:ORGANIZATION] 普通 [REDACTED:JP_BANK_ACCOUNT]です` |
| ゆうちょ銀行 | `ゆうちょ銀行 記号12345 番号12345678` | `[REDACTED:ORGANIZATION][REDACTED:JP_BANK_ACCOUNT] 番号[REDACTED:JP_BANK_ACCOUNT]` |
| 区切りなし | `免許証123456789012旅券TK1234567口座番号7654321` | `免許証[REDACTED:JP_DRIVER_LICENSE]旅券[REDACTED:JP_PASSPORT]口座番号[REDACTED:JP_BANK_ACCOUNT]` |
| 番号の種類を示す語がない | `注文番号123456789012、型番TK1234567、伝票番号1234-567890、在庫数1234567個` | `注文番号123456789012、型番TK1234567、伝票番号1234-567890、在庫数1234567個` |

## 文章

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| ビジネスメール | `お世話になっております。株式会社サンプル商事の鈴木一郎です。↵先日の件について、ご連絡は suzuki@example.co.jp または 03-1234-5678 までお願いいたします。` | `お世話になっております。[REDACTED:ORGANIZATION]の[REDACTED:PERSON]です。↵先日の件について、ご連絡は [REDACTED:EMAIL_ADDRESS] または [REDACTED:PHONE_NUMBER] までお願いいたします。` |
| 問い合わせ | `注文した商品が届きません。届け先は〒530-0001 大阪府大阪市北区梅田1-1-1、電話は06-1234-5678、名前は田中花子です。` | `注文した商品が届きません。届け先は[REDACTED:POSTAL_CODE] [REDACTED:LOCATION]、電話は[REDACTED:PHONE_NUMBER]、名前は[REDACTED:PERSON]です。` |
| 自己紹介 | `はじめまして、北海道札幌市出身の高橋健一と申します。趣味は登山です。` | `はじめまして、[REDACTED:LOCATION]出身の[REDACTED:PERSON]と申します。趣味は登山です。` |
| 議事録 | `日時：2026年12月16日 10:00〜11:00↵参加者：山田太郎、佐藤花子↵決定事項：リリースを来週に延期する` | `日時：2026年12月16日 10:00〜11:00↵[REDACTED:ORGANIZATION]者：[REDACTED:PERSON]、[REDACTED:PERSON]↵[REDACTED:PERSON]：リリースを来週に延期する` |
| チャット（口語） | `さっきの資料、鈴木さんにも送っといて！携帯は080-9876-5432だよ` | `さっきの資料、[REDACTED:PERSON]さんにも送っといて！携帯は[REDACTED:PHONE_NUMBER]だよ` |
| 医療・健康 | `患者の佐々木健太さん（45歳）は、高血圧の治療中です。` | `患者の[REDACTED:PERSON]さん（45歳）は、高血圧の治療中です。` |
| 障害報告 | `本番環境で ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee が漏えいした可能性があります。担当の山田太郎（090-1234-5678）がトークンを無効化しました。` | `本番環境で [REDACTED:github-pat] が漏えいした可能性があります。担当の[REDACTED:PERSON]（[REDACTED:PHONE_NUMBER]）がトークンを無効化しました。` |
| 引き継ぎメモ | `管理画面のログインIDは admin、パスワードは P@ssw0rd!2024 です。` | `管理画面のログインIDは admin、パスワードは P@ssw0rd!2024 です。` |
| 英語のメール | `Hi John, please send the invoice to jane.doe@example.com or call +1 415-555-0123. Thanks, Mike` | `Hi [REDACTED:PERSON], [REDACTED:ORGANIZATION] [REDACTED:EMAIL_ADDRESS] [REDACTED:ORGANIZATION] call [REDACTED:PHONE_NUMBER]. Thanks, [REDACTED:ORGANIZATION]` |

## 長めの文章

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 展示会の連絡 | `来月の展示会について共有します。会場は東京ビッグサイトで、当社からは営業部の山田太郎と開発部の佐藤花子が参加します。前日の搬入は午後3時からです。緊急時は山田の携帯（090-1234-5678）に連絡してください。なお、出展料の請求書は経理の鈴木（suzuki@example.co.jp）宛てに送ってください。` | `来月の展示会について共有します。会場は[REDACTED:LOCATION]で、当社からは[REDACTED:ORGANIZATION]の[REDACTED:PERSON]と開発部の[REDACTED:PERSON]が参加します。前日の搬入は午後3時からです。緊急時は[REDACTED:PERSON]の携帯（[REDACTED:PHONE_NUMBER]）に連絡してください。なお、出展料の請求書は経理の[REDACTED:PERSON]（[REDACTED:EMAIL_ADDRESS]）宛てに送ってください。` |
| 異動の連絡 | `各位↵4月1日付で、営業部の田中花子が大阪支社へ異動します。後任は高橋健一（takahashi@example.co.jp、内線1234）です。大阪支社の住所は大阪府大阪市北区梅田2-4-9、代表電話は06-6345-1234です。引き続きよろしくお願いいたします。` | `各位↵4月1日付で、[REDACTED:ORGANIZATION]の[REDACTED:PERSON]が[REDACTED:LOCATION]支社へ異動します。後任は[REDACTED:PERSON]（[REDACTED:EMAIL_ADDRESS]、内線1234）です。[REDACTED:LOCATION]支社の住所は[REDACTED:LOCATION]、代表電話は[REDACTED:PHONE_NUMBER]です。引き続きよろしくお願いいたします。` |
| 顧客対応記録 | `12月10日、佐藤一郎様より電話あり（080-2345-6789）。注文した掃除機が届かないとのこと。お届け先は〒150-0043 東京都渋谷区道玄坂1-2-3 渋谷マンション301号室。配送業者に確認し、翌日再配達で手配済み。お支払いはカード（4111 1111 1111 1111）で決済済み。` | `12月10日、[REDACTED:PERSON]様より電話あり（[REDACTED:PHONE_NUMBER]）。注文した掃除機が届かないとのこと。お届け先は[REDACTED:POSTAL_CODE] [REDACTED:LOCATION]。配送業者に確認し、翌日再配達で手配済み。お支払いはカード（[REDACTED:CREDIT_CARD]）で決済済み。` |
| 採用面接のメモ | `候補者：中村さくら（1995年5月20日生まれ）↵現住所：福岡県福岡市中央区天神1-1-1↵連絡先：sakura.nakamura@example.com / 090-8765-4321↵前職は株式会社サンプル技研でバックエンド開発を5年担当。面接官は山田と佐藤。次回は役員面接に進める。` | `候補者：[REDACTED:PERSON]（1995年5月20日生まれ）↵現住所：[REDACTED:LOCATION]↵連絡先：[REDACTED:EMAIL_ADDRESS] / [REDACTED:PHONE_NUMBER]↵前職は[REDACTED:ORGANIZATION]でバックエンド開発を5年担当。面接官は[REDACTED:PERSON]。次回は役員面接に進める。` |
| 障害報告書 | `12月15日22時頃、本番サーバー（10.0.12.34）で認証エラーが多発した。原因は設定ファイルに書かれていたトークン ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee の失効。担当の鈴木一郎が新しいトークンを発行し、23時10分に復旧した。Slack の通知用トークン <Slackトークン> も念のため再発行した。` | `12月15日22時頃、本番サーバー（[REDACTED:IP_ADDRESS]）で認証エラーが多発した。原因は設定ファイルに書かれていたトークン [REDACTED:github-pat] の失効。担当の[REDACTED:PERSON]が新しいトークンを発行し、23時10分に復旧した。Slack の通知用トークン [REDACTED:slack-bot-token] も念のため再発行した。` |
| 紹介状 | `〇〇病院 内科 御侍史↵患者：渡辺健太 様（52歳、男性）↵住所：愛知県名古屋市中区栄3-4-5↵高血圧と糖尿病で当院に通院中ですが、精査をお願いしたく紹介いたします。↵サンプルクリニック 院長 小林誠` | `[REDACTED:ORGANIZATION] 御侍史↵患者：[REDACTED:PERSON] 様（52歳、男性）↵住所：[REDACTED:LOCATION]↵高血圧と糖尿病で当院に通院中ですが、精査をお願いしたく紹介いたします。↵[REDACTED:ORGANIZATION] 院長 [REDACTED:PERSON]` |
| 開発の引き継ぎ | `引き継ぎ事項です。ステージングの DB は postgres://deploy:Xk9vQ2mLp7Rt4Zs8@stg-db.example.internal:5432/app です。AWS のキーは aws_access_key_id = <AWSアクセスキーID> と aws_secret_access_key = <AWSシークレットアクセスキー> を使ってください。不明点は前任の伊藤（ito@example.com）に聞いてください。` | `引き継ぎ事項です。ステージングの DB は [REDACTED:generic-credential-uri] です。AWS のキーは aws_access_key_id = [REDACTED:aws-access-token] と aws_[REDACTED:aws-secret-access-key] を使ってください。不明点は前任の[REDACTED:PERSON]（[REDACTED:EMAIL_ADDRESS]）に聞いてください。` |
| 契約書の当事者欄 | `甲：株式会社サンプル商事（東京都港区六本木6-10-1、代表取締役 山本太郎）↵乙：合同会社テスト企画（神奈川県横浜市西区みなとみらい2-2-1、代表社員 加藤美咲）↵甲と乙は、以下のとおり業務委託契約を締結する。` | `甲：[REDACTED:ORGANIZATION]（[REDACTED:LOCATION]、代表取締役 [REDACTED:PERSON]）↵乙：[REDACTED:ORGANIZATION]（[REDACTED:LOCATION]、代表社員 [REDACTED:PERSON]）↵甲と乙は、以下のとおり業務委託契約を締結する。` |
| 参加者一覧 | `勉強会の参加者↵1. 森田翔太 morita@example.com 090-1111-2222↵2. 石井真理子 ishii@example.org 080-3333-4444↵3. 松本大輔 matsumoto@example.net 070-5555-6666↵会場：京都府京都市下京区烏丸通七条下ル東塩小路町721-1` | `勉強会の参加者↵1. [REDACTED:PERSON] [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]↵2. [REDACTED:PERSON] [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]↵3. [REDACTED:PERSON] [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]↵[REDACTED:PERSON]：[REDACTED:LOCATION]` |
| 旅行の行程 | `1日目は東京駅から新幹線で京都へ移動し、清水寺と金閣寺を見学します。2日目は奈良公園で鹿を見たあと、大阪の道頓堀で夕食をとります。3日目は神戸の北野異人館を回って帰ります。` | `1日目は[REDACTED:LOCATION]から新幹線で[REDACTED:LOCATION]へ移動し、[REDACTED:LOCATION]を見学します。2日目は[REDACTED:LOCATION]で鹿を見たあと、[REDACTED:LOCATION]で夕食をとります。3日目は[REDACTED:LOCATION]を回って帰ります。` |
| 区切りのない長い文章 | `お疲れさまです営業部の山田太郎です来週の打ち合わせの件ですが先方の担当は株式会社サンプル商事の鈴木様で連絡先は03-1234-5678かsuzuki@example.co.jpです会場は東京都千代田区丸の内1-1-1のサンプルビル10階になります` | `お疲れさまです[REDACTED:ORGANIZATION]の[REDACTED:PERSON]です来週の打ち合わせの件ですが先方の担当は[REDACTED:ORGANIZATION]の[REDACTED:PERSON]様で連絡先は[REDACTED:PHONE_NUMBER]か[REDACTED:EMAIL_ADDRESS]です会場は[REDACTED:LOCATION]のサンプルビル[REDACTED:LOCATION]になります` |

## 区切りのない文章（空白・読点・句点なし）

| 対象 | 入力 | 出力 |
| --- | --- | --- |
| 氏名と電話番号 | `担当山田太郎電話09012345678` | `担当[REDACTED:PERSON]電話[REDACTED:PHONE_NUMBER]` |
| 氏名と電話番号（ハイフン付き） | `担当は山田太郎で電話は090-1234-5678です` | `担当は[REDACTED:PERSON]で電話は[REDACTED:PHONE_NUMBER]です` |
| メールアドレスの前後に日本語 | `連絡先taro@example.comまでお願いします` | `連絡先[REDACTED:EMAIL_ADDRESS]までお願いします` |
| 住所と氏名 | `東京都千代田区丸の内1-1-1山田太郎様` | `[REDACTED:LOCATION][REDACTED:PERSON]様` |
| 郵便番号と住所 | `〒100-0005東京都千代田区丸の内1-1-1` | `[REDACTED:POSTAL_CODE][REDACTED:LOCATION]` |
| 郵便番号（ハイフンなし）と住所 | `〒1000005東京都千代田区丸の内` | `[REDACTED:POSTAL_CODE][REDACTED:LOCATION]` |
| 氏名の列挙 | `参加者山田太郎佐藤花子高橋健一` | `参加者[REDACTED:PERSON]` |
| 敬称付きの氏名の列挙 | `鈴木様田中様佐藤様` | `[REDACTED:PERSON]様` |
| カード番号と有効期限 | `カード4111111111111111有効期限12/28` | `カード[REDACTED:CREDIT_CARD]有効期限12/28` |
| マイナンバー | `マイナンバー123456789018` | `マイナンバー[REDACTED:JP_MY_NUMBER]` |
| IP アドレス | `サーバー192.168.10.20に接続` | `サーバー[REDACTED:IP_ADDRESS]に接続` |
| 電話番号と内線 | `電話0312345678内線123` | `電話[REDACTED:PHONE_NUMBER]内線123` |
| 値の連続 | `山田太郎090-1234-5678taro@example.com東京都千代田区丸の内1-1-1` | `[REDACTED:PERSON][REDACTED:EMAIL_ADDRESS][REDACTED:LOCATION]` |
| IP アドレスと住所 | `ip192.168.10.20東京都渋谷区道玄坂1-2-3` | `[REDACTED:LOCATION][REDACTED:IP_ADDRESS][REDACTED:LOCATION]` |
| トークンと氏名 | `トークンghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2Ee山田太郎` | `トークン[REDACTED:github-pat][REDACTED:PERSON]` |
| 接続 URI | `接続先postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/appです` | `接続先postgres://app:Xk9vQ2mLp7Rt4Zs8@db.example.internal:5432/appです` |
| キーと値 | `password=Xk9vQ2mLp7Rt4Zs8です` | `[REDACTED:generic-password]` |
| 改行のない設定 | `GITHUB_TOKEN=ghp_x9Kd2LmQ7vRt4Yp8Zs1Wn6Bc3Hf5Jg0Aa2EeDEBUG=trueAPP_ENV=production` | `GITHUB_TOKEN=[REDACTED:github-pat]DEBUG=trueAPP_ENV=production` |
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
