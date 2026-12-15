# AgentHarnessKit

新規・既存プロジェクトに、AI が守るべき境界と変更後の検証手順を整えるためのキットです。人は守りたい業務ルールと変更範囲を伝えます。AI は既存の仕組みを調べ、必要な検査を提案し、依頼された範囲で導入します。

## まず AI に渡す

キットを対象プロジェクトとは別の場所に置き、両方を参照できる開発エージェントで次の文を使います。`<キット>` と `<対象>` は実際のフォルダの絶対パスに置き換えます。グローバル設定の変更は不要です。

**既存プロジェクトで、まず調査だけ行う**

> <キット>/AGENTS.md を開き、project-assessment を使って <対象> を調査してください。既存の CI と開発手順を尊重し、最初に導入する検査を1つ、根拠とともに提案してください。ファイル変更、依存のインストール、対象のスクリプト実行はしないでください。

**新規プロジェクトに導入する**

> <キット>/AGENTS.md の harness-bootstrap を使い、<対象> に最小の検証環境を構築してください。最初に守りたいルールは「ここに業務ルールを書く」です。検査の成功例と失敗例を示し、まだ検証できないことを報告してください。

**既存プロジェクトへ適用する**

> <対象> に先ほど選んだ検査だけを導入してください。既存の検証コマンドがあれば活用し、変更前後の結果を示してください。CI 設定の変更と外部への投稿は対象外です。

導入済みの仕組みを点検する場合は `harness-audit`、同じミスの再発を防ぐ場合は `harness-improvement` を指定します。全11スキルは [AI 向け入口](AGENTS.md) から辿れます。

## 任意のリファレンス運用: Issue 駆動で進める (`ticket-flow`)

`tools/ticket_flow.py` は対象プロジェクトへのハーネス導入に必須ではなく、**設定ファイル（`--config` / `.agent-harness/ticket-flow.json`、[ticket-flow-config.schema.json](schemas/ticket-flow-config.schema.json)）でポリシー調整できる 1 つのリファレンス運用**です。GitHub / GitHub Enterprise Server / オフラインフィクスチャの Issue を依存関係付きで進める場合は [Issue 駆動デリバリ](skills/issue-driven-development/SKILL.md) および [Issue トリアージ](skills/issue-triage/SKILL.md) を利用できます。別のトラッカーや非 Python スタックを使うチームでも、[独立レビュー](skills/independent-review/SKILL.md)（`packet` / `packet-check` / `review validate` / `review verify`）は GitHub Issue 番号や `unittest` なしで単独利用できます。

```sh
python tools/ticket_flow.py next --github
python tools/ticket_flow.py next --github --issue 16
python tools/ticket_flow.py graph --github
python tools/ticket_flow.py triage preview --proposal proposal.json --github
python tools/ticket_flow.py board sync --config board.json --issue 16 --target in_progress --actor agent-1
python tools/ticket_flow.py deliver preflight --repo-root . --base main
python tools/ticket_flow.py packet --repo-root . --base main --ref PROJ-123 --criteria "Boundary rule enforced" --out /tmp/packet.json
```

- **設定によるポリシー切り替え**: `--config`（または対象リポジトリ直下の `.agent-harness/ticket-flow.json`）で GitHub Enterprise Server のホスト、任意マイルストーン、優先度ラベル、ブランチ接頭辞、保護ブランチパターン、検証コマンド（未指定時は `.agent-harness/verify.py` を自動検出）を構成できます。
- **次に着手できる Issue を選ぶ**: `next` は設定されたフェーズ順・優先度・残余パス長・下流件数で 1 件を選びます（トラッキング親・作業中・オープン PR あり・未完了ブロッカーありは除外）。
- **途中のセッションから再開する**: `python tools/ticket_flow.py run resume --state <state.json>` で既存の claim を二重取得せずに再開位置を確認できます。
- **読み取り専用のレビューパケット**: `packet` / `packet-check` は `--issue` なしのトラッカー非依存レビューにも対応し、差分・未追跡ファイル・検証結果をまとめ、秘密情報と実装者の判定を除外し、入力変更時の陳腐化を検出します。
- **引き継ぎとチェックポイント証拠**: [ticket-flow-handoff](patterns/ticket-flow-handoff.md) に新規セッション向けの再現手順と Phase 0 の検証記録をまとめています。

## 1分で試す

Python 3.10 以上の標準ライブラリを使います。キットのルートで以下を実行します。

```sh
python examples/demo.py
```

一時フォルダ内に架空のプロジェクトを作り、画面から会計処理への禁止された間接依存を検出します。

| 場面 | 期待結果 |
| --- | --- |
| 初期状態で検査が未登録 | NOT_RUN |
| 許可された依存だけがある | PASS |
| 共通モジュール経由で禁止された依存を追加 | FAIL |
| 元の依存に戻す | PASS |

途中の FAIL は意図した動作です。[サンプルの前提](examples/boundary.md) と実際の製品コードの検査範囲は区別してください。

## 手動で導入する場合

以下は対象ルートに Node.js の `test` スクリプトがあり、実行内容を確認済みの場合の例です。キットのルートから実行します。

```sh
python tools/kit.py assess "../my-project"
python tools/kit.py plan "../my-project" --check node-test --plan-out /tmp/my-project-plan.json
python tools/kit.py apply "../my-project" --plan /tmp/my-project-plan.json
```

- `assess` はルートと直下の構成を調べます。検査候補はルートのみです。複数アプリの構成では CI も確認します。
- `plan` はファイルを作らず、追加予定の差分と整合性ダイジェスト（`--plan-out` で対象外に保存）を出力します。検査なしの場合は `--scaffold-only` を明示します。
- `apply` は `--plan` でレビュー済み計画を受け取り、入力・テンプレート・出力の一致を検証してから `.agent-harness/checks.json` と `.agent-harness/verify.py` を作成します。計画の整合性検証と人による承認は別です。`AGENTS.md` は存在しない場合だけ作成します。既存の `.agent-harness` があれば停止します。
- `--check` は候補の ID ごとに指定します。`--scaffold-only` 時は空の検査設定になり、検査を登録して実行するまで `READY` になりません。
- 別セッションでも対象プロジェクト内だけでスキルを発見したい場合は `python tools/kit.py bundle "../my-project" --apply`（`--apply` なしでプレビュー）で `.agent-harness/kit/` に最小スキルセットを配置できます。既存の `AGENTS.md` は上書きせず、追記用スニペットを提案します。

導入コマンドは対象プロジェクトのスクリプトを実行しません。検査設定と呼び出し先を確認したうえで、信頼できる対象プロジェクトのルートから次を実行します。

```sh
python .agent-harness/verify.py
```

実行結果は標準出力の JSON、検査ログは標準エラーに出ます。終了コードは成功が 0、失敗が 1、未設定・未実行を含む場合は 2 です。失敗と未実行が混在する場合は 1 です。[検証結果の読み方](patterns/gate.md) も参照してください。

## 人が決めること

- どの業務上の失敗を防ぐか、どの変更を許可するか。
- 検査基準の緩和、例外、外部共有を誰が承認するか。
- 未実行の検査や実機確認を残して、どこまで進めてよいか。

PASS は登録したコマンドが成功したことを表します。テスト件数や実機での動作は各検査の証拠で確認してください。キット自身は開発効率の収集や外部通信を行いません。対象の検査コマンドには別途通信やファイル変更が伴う場合があります。

## よくある質問

**会社固有のルールはどこに置く？**

[社内向けの設定例](examples/team-policy.md) を参考に、会社が管理する場所に置きます。既存の運用や規定を優先し、設定の矛盾は担当者に伝えます。

**対象側に Python を追加できない場合は？**

AI は Markdown の指示だけを参照し、既存のビルドツールで同じ検証手順を構成できます。[技術スタック別の確認事項](adapters/stacks.md) および [Laravel ゲート設定例](examples/laravel-gate/README.md) を参照してください。

**導入を取り消すには？**

差分を確認し、今回追加したファイルだけを戻します。途中失敗した導入の後片付けには `python tools/kit.py recover "<対象>" --plan <plan.json> --apply`（`--apply` なしでプレビュー）を使えます。キットが追加したファイルだけを対象とし、既存のガイドや後から追加した検査は残します。自動的な CI 登録や常駐プロセスはありません。

**キット自体を検証するには？**

キットのルートで単一の検証コマンドを実行します（Windows / Linux の GitHub Actions CI でも同じコマンドを実行します）。

```sh
python tools/verify_kit.py --mode full
python tools/verify_kit.py --mode fast --module tests.test_kit
```

必須 CI チェック名: `Kit Verification (ubuntu-latest, 3.10)`, `Kit Verification (ubuntu-latest, 3.12)`, `Kit Verification (windows-latest, 3.10)`, `Kit Verification (windows-latest, 3.12)`。単体テストのみ実行する場合は `python -m unittest discover -s tests -v` を使います。
