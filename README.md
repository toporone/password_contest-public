# パスワード耐久大会

大会用に作った架空のパスワードが、辞書・パターン・総当たりによる探索でどれだけ持ちこたえるかを競う教材です。チーム登録、解析の進捗表示、結果のランキングをブラウザーで利用できます。

参加には架空のチーム名と、大会専用に作った半角小文字英数字8文字を使ってください。入力値はサーバー上の `teams.json` に平文で保存され、解析結果に表示されます。

## セットアップ

Python 3.11 を使います。CPUで動作し、CUDA対応のNVIDIA GPUが利用できる環境ではGPUも使用できます。

```sh
python -m venv .venv
```

仮想環境を有効にします。Windows PowerShellでは `.\.venv\Scripts\Activate.ps1`、macOS・Linuxでは `source .venv/bin/activate` を実行します。

```sh
python -m pip install -r requirements.txt
python app.py
```

1. 参加者は `http://127.0.0.1:5000/` でチーム名と大会用のパスワードを登録します。
2. 主催者は `http://127.0.0.1:5000/admin` で解析を実行し、進捗とランキングを確認します。

複数端末で使う場合は [ネットワーク設定](DEPLOY.md) を参照してください。

## CLI

Webサーバーを起動せず、架空の入力で動作を確認できます。

```sh
python cli.py --password labx7316
python cli.py --interactive
```

`dictionaries/custom.txt` には動作確認用の架空サンプルが入っています。
