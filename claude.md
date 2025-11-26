# Web脆弱性検証ツール プロジェクト

## 概要

WebサイトのJavaScript/CSS/CMSのバージョンを検出し、脆弱性を検証するツール群。

## ファイル構成

```
web_version_checker/
├── web_version_checker.py   # URLからJS/CSS/CMSバージョンを検出 → CSV出力
├── vuln_checker.py          # ExcelリストをMyJVN APIで脆弱性検証 → Excel出力
├── requirements.txt         # 依存パッケージ
└── claude.md                # このファイル
```

## 依存パッケージ

```
requests>=2.28.0
beautifulsoup4>=4.11.0
lxml>=4.9.0
openpyxl>=3.1.0
```

インストール: `pip install -r requirements.txt`

---

## ツール1: web_version_checker.py

### 機能
- URLを入力として、トップページで使用されているJS/CSS/CMSのバージョンを検出
- CSV形式で出力

### 使用方法
```bash
python web_version_checker.py <URL> [-o OUTPUT_FILE] [-k]
```

### オプション
- `-o, --output`: 出力ファイル名（省略時は標準出力）
- `-k, --insecure`: SSL証明書の検証をスキップ

### 出力形式
CSV（サイト名、URL、ソフトウェア名、バージョン名）

---

## ツール2: vuln_checker.py

### 機能
- Excelのソフトウェアリストを読み込み
- MyJVN API（JVN iPedia）で脆弱性を検索
- jQuery/jQuery UI/WordPressは決め打ちデータベースで高速判定（APIを使用しない）
- 結果をExcelに追記（脆弱性ID、リスクレベル、詳細）

### 使用方法
```bash
python vuln_checker.py <入力Excel> [-o 出力Excel] [-k]
```

### オプション
- `-o, --output`: 出力ファイル名（省略時は`入力ファイル名_vuln.xlsx`）
- `-k, --insecure`: SSL証明書の検証をスキップ（TLSエラー対策）

### 入力Excelの必須列
- サイト名
- 管理部門
- URL
- ソフトウェア名
- バージョン名

### 追加される列
1. 脆弱性（JVNDB-YYYY-NNNNNN形式のIDリスト）
2. リスクレベル（CVSSスコアベース、セル背景色付き）
3. 詳細/対象バージョン

### リスクレベルの色分け（CVSSスコア基準）
| CVSSスコア | リスクレベル | 色 |
|-----------|------------|-----|
| 9.0〜10.0 | 緊急 (Critical) | 赤 (FF0000) |
| 7.0〜8.9 | 重要 (High) | オレンジ (FFA500) |
| 4.0〜6.9 | 警告 (Medium) | 黄色 (FFFF00) |
| 0.1〜3.9 | 注意 (Low) | 薄緑 (90EE90) |
| 0.0 | なし (None) | 白 |

### バージョン不明時の処理
- 「不明」「検出」「unknown」「-」の場合は「判定対象外」として処理をスキップ

---

## jQuery/jQuery UI/WordPress/WP-Slimstat 決め打ち脆弱性データベース

MyJVN APIの接続問題を回避するため、jQuery/WordPress/WP-Slimstat関連は内蔵データベースで判定（APIを使用しない）。

### jQuery
| CVE | 修正バージョン | 深刻度 | 概要 |
|-----|--------------|--------|------|
| CVE-2020-11023 | 3.5.0 | 6.9 | option要素のXSS |
| CVE-2020-11022 | 3.5.0 | 6.1 | HTMLサニタイズ不備 |
| CVE-2019-11358 | 3.4.0 | 6.1 | Prototype Pollution |
| CVE-2015-9251 | 3.0.0 | 6.1 | Ajaxリクエスト経由XSS |

### jQuery UI
| CVE | 修正バージョン | 深刻度 | 概要 |
|-----|--------------|--------|------|
| CVE-2022-31160 | 1.13.2 | 6.1 | checkboxradioのXSS |
| CVE-2021-41184 | 1.13.0 | 6.5 | .position() ofオプションXSS |
| CVE-2021-41183 | 1.13.0 | 6.5 | Datepicker *TextオプションXSS |
| CVE-2021-41182 | 1.13.0 | 6.5 | Datepicker altFieldオプションXSS |

### WordPress（主要な脆弱性のみ掲載）
| CVE | 修正バージョン | 深刻度 | 概要 |
|-----|--------------|--------|------|
| CVE-2025-58674 | 6.8.3 | 6.4 | XSS脆弱性 |
| CVE-2025-58246 | 6.8.3 | 4.3 | セキュリティ脆弱性 |
| CVE-2024-31211 | 6.4.2 | 9.8 | 緊急脆弱性 |
| CVE-2024-31111 | 6.5.5 | 6.4 | XSS脆弱性 |
| CVE-2024-6307 | 6.5.5 | 6.4 | XSS脆弱性 |
| CVE-2024-4439 | 6.5.2 | 7.2 | セキュリティ脆弱性 |
| CVE-2023-2745 | 6.2.1 | 6.1 | XSS脆弱性 |
| CVE-2021-44223 | 5.8 | 9.8 | 緊急脆弱性 |
| CVE-2020-28039 | 5.5.2 | 9.1 | 緊急脆弱性 |
| CVE-2017-14723 | 4.8.2 | 9.8 | SQLインジェクション |
| CVE-2017-5611 | 4.7.2 | 9.8 | 緊急脆弱性 |

※ WordPress は2023年以降の脆弱性は警告以上、2022年以前は緊急のみを掲載

参考: https://tane-creative.co.jp/column/6133/ (jQuery)
参考: https://tane-creative.co.jp/column/8427/ (jQuery UI)
参考: https://tane-creative.co.jp/column/6335/ (WordPress)

---

## 技術的な実装詳細

### TLS/SSL対策
- `-k`オプション時にカスタムTLSAdapterを使用
- `ssl.CERT_NONE`でSSL検証スキップ
- `DEFAULT:@SECLEVEL=1`で古い暗号スイートに対応
- 最大3回のリトライ（バックオフ付き）

### ソフトウェア名の正規化
- 拡張子除去（.js, .css, .min）
- バージョン番号除去（-1.2.3等）
- ハッシュ値除去（.c1cea533ba5da95c3d32等）

### 誤検出防止
- 脆弱性タイトルにソフトウェア名が含まれるかチェック
- 単語境界を考慮したマッチング（`\b`正規表現）

---

## 既知の問題

1. MyJVN APIへの接続で`SSL: UNEXPECTED_EOF_WHILE_READING`エラーが発生することがある
   - 対策: `-k`オプションを使用、またはリトライで対応
   - jQuery/WordPress関連は内蔵データベースで判定するため影響なし

2. 一部のソフトウェアは名前が一般的すぎて誤検出の可能性あり
   - 対策: `is_software_match()`関数でタイトル照合

---

## 今後の拡張案

- NVD（National Vulnerability Database）との連携
- CVE番号での詳細検索
- 自動修正提案機能
- 定期実行スケジューラー
- レポート生成機能（PDF/HTML）
- 他の主要ライブラリ（Bootstrap, Vue.js, React等）の決め打ちデータベース追加

---

## 変更履歴

### 2025-11-26（最新）
- **WordPress決め打ち脆弱性データベースを追加**（APIを使用せず高速判定）
- 主要なWordPress脆弱性25件を内蔵データベース化
- バージョン範囲判定の改善（複数条件、範囲指定に対応）

### 2024-XX-XX
- バージョン不明時は判定をスキップするよう変更
- 誤検出防止のためソフトウェア名照合を追加
- jQuery/jQuery UIの決め打ち脆弱性データベースを追加
- TLS設定調整（カスタムアダプター、暗号スイート緩和）
- `-k`オプションでSSL検証スキップ対応
