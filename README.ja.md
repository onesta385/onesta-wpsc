# ONEsta WP SAFE Core

WP SAFEの走査エンジンで、オフラインのWordPressコピーで対象となる種類のファイルの追加・変更・削除を調べられます。PHP 8.2以降とPDO SQLiteが必要です。基準は利用者が明示的に承認します。走査の再開方法、標準uploadsで調べる実行可能ファイルと未検査範囲、出力の読み方は[走査・復旧マニュアル](docs/integrity.md)にあります。

検証環境はWindowsです。LinuxとmacOSは未検証です。最初にオフラインコピーを走査し、結果と対象の走査IDを確認してから基準を承認します。

```sh
php integrity.php run ABS_COPY ABS_PRIVATE_STATE
php integrity.php approve ABS_COPY ABS_PRIVATE_STATE RUN_ID
php integrity.php run ABS_COPY ABS_PRIVATE_STATE
```

管理しているWordPressの設定、PHP・本体・プラグイン・テーマの版、用意したファイル指紋を、手元で確認するツールです。入力と診断結果はJSONです。

Python 3.10以降で配布物を展開し、そのフォルダで実行してください。

```sh
python -I wpsc.py examples/inventory.json
python -I wpsc.py examples/inventory.json --rules examples/rules.json
```

2つ目の例は、架空のプラグイン版が例示用の範囲に該当し、警告と終了コード1が返ります。版の判定には利用者が用意した信頼できるルールが必要です。同梱例は実在の脆弱性情報を表しません。ルールによる未評価と、任意の指紋比較を指定していない状態を区別します。

任意のWP-CLI補助を使うと、管理者が自分の環境でインベントリを作れます。保存先は公開ディレクトリの外にしてください。コンポーネント名と版は構成情報に当たります。

[インストール](docs/install.md)・[入力と結果の読み方](docs/usage.md)・[不具合の連絡](SECURITY.md)。ライセンスは[GPL-2.0-or-later](LICENSE)です。

最初の例は未評価の項目があるため終了コード3を返します。WP-CLIはMUプラグインとドロップインも読み込みます。侵害が疑われるコピーではWordPressを起動せず、PHPの走査・配布物照合を使ってください。
