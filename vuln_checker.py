#!/usr/bin/env python3
"""
脆弱性チェッカー - ExcelのソフトウェアリストをMyJVN APIで脆弱性検証

使用方法:
    python vuln_checker.py <入力Excel> [-o 出力Excel]

出力:
    脆弱性情報とリスクレベルを追記したExcelファイル
"""

import sys
import re
import time
import argparse
import ssl
import xml.etree.ElementTree as ET
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlencode
import urllib3
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib3.util.ssl_ import create_urllib3_context
from openpyxl import load_workbook
from openpyxl.styles import Font, PatternFill, Alignment

# SSL警告を抑制
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# カスタムTLSアダプター
class TLSAdapter(HTTPAdapter):
    """古いTLS設定に対応するアダプター"""
    def __init__(self, ssl_context=None, **kwargs):
        self.ssl_context = ssl_context
        super().__init__(**kwargs)
    
    def init_poolmanager(self, *args, **kwargs):
        if self.ssl_context:
            kwargs['ssl_context'] = self.ssl_context
        return super().init_poolmanager(*args, **kwargs)


# MyJVN API エンドポイント
MYJVN_API_BASE = "https://jvndb.jvn.jp/myjvn"

# リクエスト間隔（秒）- APIに負荷をかけないため
REQUEST_INTERVAL = 1.0

# リクエストタイムアウト（秒）
REQUEST_TIMEOUT = 30

# User-Agent
USER_AGENT = "VulnChecker/1.0 (Security Audit Tool)"


# jQuery/jQuery UI/WordPress/WP-Slimstat の決め打ち脆弱性データベース
# 参考: https://tane-creative.co.jp/column/6133/ (jQuery)
# 参考: https://tane-creative.co.jp/column/8427/ (jQuery UI)
# 参考: https://tane-creative.co.jp/column/6335/ (WordPress)
# 参考: CVE-2024-9548, CVE-2023-4598, CVE-2023-4597 (WP-Slimstat)
JQUERY_VULNS = {
    "jquery": [
        {
            "id": "CVE-2020-11023",
            "title": "jQuery XSS脆弱性 (option要素の不適切な処理)",
            "cvss_score": 6.9,
            "affected_versions": "< 3.5.0",
            "fixed_version": "3.5.0",
            "description": "信頼できないソースの「option」要素を含むHTMLをDOM操作メソッドで処理するとXSS攻撃が可能"
        },
        {
            "id": "CVE-2020-11022",
            "title": "jQuery XSS脆弱性 (HTMLサニタイズ不備)",
            "cvss_score": 6.1,
            "affected_versions": "< 3.5.0",
            "fixed_version": "3.5.0",
            "description": "HTML文字列を.html()や.append()等で渡す際にXSS攻撃が可能"
        },
        {
            "id": "CVE-2019-11358",
            "title": "jQuery Prototype Pollution脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 3.4.0",
            "fixed_version": "3.4.0",
            "description": "$.extend(true, {}, ...)によるPrototype Pollution攻撃が可能"
        },
        {
            "id": "CVE-2015-9251",
            "title": "jQuery XSS脆弱性 (Ajaxリクエスト)",
            "cvss_score": 6.1,
            "affected_versions": "< 3.0.0",
            "fixed_version": "3.0.0",
            "description": "Ajaxリクエストにtext/javascriptレスポンスを返されるとコード実行の可能性"
        },
    ],
    "jquery-ui": [
        {
            "id": "CVE-2021-41184",
            "title": "jQuery UI XSS脆弱性 (.position() ofオプション)",
            "cvss_score": 6.5,
            "affected_versions": "< 1.13.0",
            "fixed_version": "1.13.0",
            "description": ".position()ユーティリティのofオプションを経由したXSS攻撃が可能"
        },
        {
            "id": "CVE-2021-41183",
            "title": "jQuery UI XSS脆弱性 (Datepicker *Textオプション)",
            "cvss_score": 6.5,
            "affected_versions": "< 1.13.0",
            "fixed_version": "1.13.0",
            "description": "Datepickerウィジェットの*Textオプションを経由したXSS攻撃が可能"
        },
        {
            "id": "CVE-2021-41182",
            "title": "jQuery UI XSS脆弱性 (Datepicker altFieldオプション)",
            "cvss_score": 6.5,
            "affected_versions": "< 1.13.0",
            "fixed_version": "1.13.0",
            "description": "DatepickerウィジェットのaltFieldオプションを経由したXSS攻撃が可能"
        },
        {
            "id": "CVE-2022-31160",
            "title": "jQuery UI XSS脆弱性 (checkboxradio)",
            "cvss_score": 6.1,
            "affected_versions": "< 1.13.2",
            "fixed_version": "1.13.2",
            "description": "checkboxradioウィジェットでの不適切な入力検証によるXSS攻撃が可能"
        },
    ],
    "jquery-migrate": [
        {
            "id": "INFO-001",
            "title": "jQuery Migrateは移行支援用ライブラリ",
            "cvss_score": 0.0,
            "affected_versions": "*",
            "fixed_version": "-",
            "description": "本番環境での使用は非推奨。jQuery本体を最新版にアップデートすることを推奨"
        },
    ],
    "wordpress": [
        {
            "id": "CVE-2025-58674",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.4,
            "affected_versions": "< 6.8.3, < 6.7.4, < 6.6.4, < 6.5.7, < 6.4.7, < 6.3.7, < 6.2.8, < 6.1.9, < 6.0.11, < 5.9.12, < 5.8.12, < 5.7.14, < 5.6.16, < 5.5.17, < 5.4.18, < 5.3.20, < 5.2.23, < 5.1.21, < 5.0.24, < 4.9.28, < 4.8.27, < 4.7.31",
            "fixed_version": "6.8.3",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2025-58246",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 4.3,
            "affected_versions": "< 6.8.3, < 6.7.4, < 6.6.4, < 6.5.7, < 6.4.7, < 6.3.7, < 6.2.8, < 6.1.9, < 6.0.11, < 5.9.12, < 5.8.12, < 5.7.14, < 5.6.16, < 5.5.17, < 5.4.18, < 5.3.20, < 5.2.23, < 5.1.21, < 5.0.24, < 4.9.28, < 4.8.27, < 4.7.31",
            "fixed_version": "6.8.3",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2024-32111",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 4.3,
            "affected_versions": "< 6.5.5, < 6.4.5, < 6.3.5, < 6.2.6, < 6.1.7, < 6.0.9, < 5.9.10, < 5.8.10, < 5.7.12, < 5.6.14, < 5.5.15, < 5.4.16, < 5.3.18, < 5.2.21, < 5.1.19, < 5.0.22, < 4.9.26, < 4.8.25, < 4.7.29, < 4.6.29, < 4.5.32, < 4.4.33, < 4.3.34, < 4.2.38, < 4.1.41",
            "fixed_version": "6.5.5",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2024-31211",
            "title": "WordPress 緊急脆弱性",
            "cvss_score": 9.8,
            "affected_versions": "6.4 - 6.4.1",
            "fixed_version": "6.4.2",
            "description": "緊急の脆弱性"
        },
        {
            "id": "CVE-2024-31111",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.4,
            "affected_versions": "< 6.5.5, < 6.4.5, < 6.3.5, < 6.2.6, < 6.1.7, < 6.0.9, < 5.9.10",
            "fixed_version": "6.5.5",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2024-6307",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.4,
            "affected_versions": "< 6.5.5, < 6.4.5, < 6.3.5, < 6.2.6, < 6.1.7, < 6.0.9, < 5.9.10",
            "fixed_version": "6.5.5",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2024-4439",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 7.2,
            "affected_versions": "< 6.5.2, < 6.4.4, < 6.3.4, < 6.2.5, < 6.1.6, < 6.0.8",
            "fixed_version": "6.5.2",
            "description": "重要なセキュリティ脆弱性"
        },
        {
            "id": "CVE-2023-39999",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 4.3,
            "affected_versions": "< 6.3.2, < 6.2.3, < 6.1.4, < 6.0.6, < 5.9.8, < 5.8.8, < 5.7.10, < 5.6.12, < 5.5.13, < 5.4.14, < 5.3.16, < 5.2.19, < 5.1.17, < 5.0.20, < 4.9.24, < 4.8.23, < 4.7.27, < 4.6.27, < 4.5.30, < 4.4.31, < 4.3.32, < 4.2.36, < 4.1.39",
            "fixed_version": "6.3.2",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2023-38000",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 5.4,
            "affected_versions": "< 6.3.2, < 6.2.3, < 6.1.4, < 6.0.6, < 5.9.8",
            "fixed_version": "6.3.2",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2023-5692",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 5.3,
            "affected_versions": "< 6.5",
            "fixed_version": "6.5",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2023-5561",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 5.3,
            "affected_versions": "< 6.3.2, < 6.2.3, < 6.1.4, < 6.0.6, < 5.9.8, < 5.8.8, < 5.7.10, < 5.6.12, < 5.5.13, < 5.4.14, < 5.3.16, < 5.2.19, < 5.1.17, < 5.0.20, < 4.9.24, < 4.8.23, < 4.7.27",
            "fixed_version": "6.3.2",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2023-2745",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 6.2.1, < 6.1.2, < 6.0.4, < 5.9.6, < 5.8.7, < 5.7.9, < 5.6.11, < 5.5.12, < 5.4.13, < 5.3.15, < 5.2.18, < 5.1.16, < 5.0.19, < 4.9.23, < 4.8.22, < 4.7.26, < 4.6.26, < 4.5.29, < 4.4.30, < 4.3.31, < 4.2.35, < 4.1.38",
            "fixed_version": "6.2.1",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2021-44223",
            "title": "WordPress 緊急脆弱性",
            "cvss_score": 9.8,
            "affected_versions": "< 5.8",
            "fixed_version": "5.8",
            "description": "緊急の脆弱性"
        },
        {
            "id": "CVE-2020-28039",
            "title": "WordPress 緊急脆弱性",
            "cvss_score": 9.1,
            "affected_versions": "< 5.5.2, < 5.4.3, < 5.3.5, < 5.2.8, < 5.1.7, < 5.0.11, < 4.9.16, < 4.8.15, < 4.7.19, < 4.6.20, < 4.5.23, < 4.4.24, < 4.3.25, < 4.2.29, < 4.1.32, < 4.0.32, < 3.9.33, < 3.8.35, < 3.7.35",
            "fixed_version": "5.5.2",
            "description": "緊急の脆弱性"
        },
        {
            "id": "CVE-2020-28037",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 7.8,
            "affected_versions": "< 5.5.2",
            "fixed_version": "5.5.2",
            "description": "重要なセキュリティ脆弱性"
        },
        {
            "id": "CVE-2020-28036",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 5.5.2",
            "fixed_version": "5.5.2",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2020-28035",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 7.5,
            "affected_versions": "< 5.5.2",
            "fixed_version": "5.5.2",
            "description": "重要なセキュリティ脆弱性"
        },
        {
            "id": "CVE-2020-28032",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 5.5.2",
            "fixed_version": "5.5.2",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2019-20041",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 7.5,
            "affected_versions": "< 5.3.1",
            "fixed_version": "5.3.1",
            "description": "重要なセキュリティ脆弱性"
        },
        {
            "id": "CVE-2019-17670",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 5.2.4",
            "fixed_version": "5.2.4",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2019-17669",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 4.3,
            "affected_versions": "< 5.2.4",
            "fixed_version": "5.2.4",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2018-20148",
            "title": "WordPress セキュリティ脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 5.0.1",
            "fixed_version": "5.0.1",
            "description": "セキュリティ脆弱性"
        },
        {
            "id": "CVE-2017-16510",
            "title": "WordPress XSS脆弱性",
            "cvss_score": 6.1,
            "affected_versions": "< 4.9",
            "fixed_version": "4.9",
            "description": "XSS脆弱性"
        },
        {
            "id": "CVE-2017-14723",
            "title": "WordPress SQLインジェクション脆弱性",
            "cvss_score": 9.8,
            "affected_versions": "< 4.8.2",
            "fixed_version": "4.8.2",
            "description": "SQLインジェクション脆弱性"
        },
        {
            "id": "CVE-2017-5611",
            "title": "WordPress 緊急脆弱性",
            "cvss_score": 9.8,
            "affected_versions": "< 4.7.2",
            "fixed_version": "4.7.2",
            "description": "緊急の脆弱性"
        },
    ],
    "wp-slimstat": [
        {
            "id": "CVE-2024-9548",
            "title": "WP-Slimstat ストアドXSS脆弱性 (resource パラメータ)",
            "cvss_score": 7.2,
            "affected_versions": "< 5.2.7",
            "fixed_version": "5.2.7",
            "description": "resourceパラメータを使ったログ記録機能におけるストアドXSS。認証なし攻撃も可能"
        },
        {
            "id": "CVE-2023-4598",
            "title": "WP-Slimstat SQLインジェクション脆弱性 (shortcode)",
            "cvss_score": 8.8,
            "affected_versions": "< 5.1.0",
            "fixed_version": "5.1.0",
            "description": "shortcodeによるSQLインジェクション。認証済み（投稿者以上）ユーザーによる不正SQL実行が可能"
        },
        {
            "id": "CVE-2023-4597",
            "title": "WP-Slimstat ストアドXSS脆弱性 (shortcode)",
            "cvss_score": 6.4,
            "affected_versions": "< 5.1.0",
            "fixed_version": "5.1.0",
            "description": "shortcodeを通したストアドXSS。コンテンツに悪意あるスクリプトが混入され任意のスクリプト実行が可能"
        },
    ],
}


def parse_version(version_str: str) -> Tuple[int, ...]:
    """バージョン文字列を比較可能なタプルに変換"""
    if not version_str:
        return (0,)
    # 数字以外を除去してパース
    cleaned = re.sub(r'[^0-9.]', '', version_str)
    parts = cleaned.split('.')
    try:
        return tuple(int(p) for p in parts if p)
    except ValueError:
        return (0,)


def check_builtin_vuln(software_name: str, version: str) -> List[Dict[str, Any]]:
    """
    jQuery/jQuery UI/WordPress/WP-Slimstatの脆弱性を決め打ちでチェック
    戻り値: 該当する脆弱性のリスト、またはNone（対象外の場合）
    """
    name_lower = software_name.lower().strip()

    # 対象のソフトウェアか判定
    vuln_key = None
    if name_lower in ["jquery", "jquery-core", "jquery.js"]:
        vuln_key = "jquery"
    elif name_lower in ["jquery-ui", "jqueryui", "jquery.ui", "jquery-ui-core"]:
        vuln_key = "jquery-ui"
    elif name_lower in ["jquery-migrate", "jquery.migrate"]:
        vuln_key = "jquery-migrate"
    elif name_lower in ["wordpress", "wp", "wordpress-core"]:
        vuln_key = "wordpress"
    elif name_lower in ["wp-slimstat", "slimstat", "slimstat-analytics"]:
        vuln_key = "wp-slimstat"

    if vuln_key is None:
        return None  # 対象外

    vulns = JQUERY_VULNS.get(vuln_key, [])
    if not vulns:
        return None

    # バージョンをパース
    user_version = parse_version(version)

    affected = []
    for vuln in vulns:
        fixed_ver_str = vuln.get("fixed_version", "")
        affected_ver_str = vuln.get("affected_versions", "")

        # 全バージョン対象
        if affected_ver_str == "*":
            affected.append(vuln)
            continue

        # バージョン範囲チェック（例: "6.4 - 6.4.1"）
        if " - " in affected_ver_str:
            range_parts = affected_ver_str.split(" - ")
            if len(range_parts) == 2:
                min_ver = parse_version(range_parts[0].strip())
                max_ver = parse_version(range_parts[1].strip())
                if min_ver <= user_version <= max_ver:
                    affected.append(vuln)
                continue

        # 複数の修正バージョン形式をチェック（例: "< 6.8.3, < 6.7.4"）
        if "," in affected_ver_str:
            # 複数の条件がある場合、いずれかに該当すれば脆弱
            for condition in affected_ver_str.split(","):
                condition = condition.strip()
                if condition.startswith("< "):
                    check_ver = parse_version(condition[2:].strip())
                    if user_version < check_ver:
                        affected.append(vuln)
                        break
        elif affected_ver_str.startswith("< "):
            # 単一の条件チェック
            check_ver = parse_version(affected_ver_str[2:].strip())
            if user_version < check_ver:
                affected.append(vuln)
        elif fixed_ver_str and fixed_ver_str != "-":
            # 修正バージョンより古い場合
            fixed_version = parse_version(fixed_ver_str)
            if user_version < fixed_version:
                affected.append(vuln)

    return affected

# CVSSスコアに基づくリスクレベル
def get_risk_level(cvss_score: float) -> str:
    """CVSSスコアからリスクレベルを判定"""
    if cvss_score >= 9.0:
        return "緊急 (Critical)"
    elif cvss_score >= 7.0:
        return "重要 (High)"
    elif cvss_score >= 4.0:
        return "警告 (Medium)"
    elif cvss_score >= 0.1:
        return "注意 (Low)"
    else:
        return "なし (None)"


def get_risk_color(cvss_score: float) -> str:
    """CVSSスコアに基づく色（Excel用）"""
    if cvss_score >= 9.0:
        return "FF0000"  # 赤
    elif cvss_score >= 7.0:
        return "FFA500"  # オレンジ
    elif cvss_score >= 4.0:
        return "FFFF00"  # 黄色
    elif cvss_score >= 0.1:
        return "90EE90"  # 薄緑
    else:
        return "FFFFFF"  # 白


class MyJVNClient:
    """MyJVN API クライアント"""
    
    def __init__(self, verify_ssl: bool = True):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.verify_ssl = verify_ssl
        self.cache: Dict[str, Any] = {}
        
        # リトライ設定
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        
        # TLS設定を調整
        if not verify_ssl:
            # SSL検証スキップ時はカスタムコンテキストを使用
            ctx = create_urllib3_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers('DEFAULT:@SECLEVEL=1')
            adapter = TLSAdapter(ssl_context=ctx, max_retries=retry_strategy)
        else:
            # 通常のアダプター
            adapter = HTTPAdapter(max_retries=retry_strategy)
        
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
    
    def _request(self, method: str, params: Dict[str, str]) -> Optional[ET.Element]:
        """APIリクエストを実行"""
        params["method"] = method
        params["feed"] = "hnd"  # HNDバージョンを使用
        
        url = f"{MYJVN_API_BASE}?{urlencode(params)}"
        
        max_attempts = 3
        for attempt in range(max_attempts):
            try:
                response = self.session.get(
                    url, 
                    timeout=REQUEST_TIMEOUT,
                    verify=self.verify_ssl
                )
                response.raise_for_status()
                break
            except (requests.exceptions.SSLError, requests.exceptions.ConnectionError) as e:
                if attempt < max_attempts - 1:
                    wait_time = (attempt + 1) * 2
                    print(f"  接続エラー、{wait_time}秒後にリトライ... ({attempt + 1}/{max_attempts})", file=sys.stderr)
                    time.sleep(wait_time)
                    continue
                else:
                    print(f"  API Error (SSL/Connection): {e}", file=sys.stderr)
                    return None
            except requests.RequestException as e:
                print(f"  API Error: {e}", file=sys.stderr)
                return None
        else:
            return None
        
        try:
            
            # XMLをパース
            root = ET.fromstring(response.content)
            return root
        except requests.RequestException as e:
            print(f"  API Error: {e}", file=sys.stderr)
            return None
        except ET.ParseError as e:
            print(f"  XML Parse Error: {e}", file=sys.stderr)
            return None
    
    def search_vulnerabilities(self, keyword: str, max_results: int = 50) -> List[Dict[str, Any]]:
        """キーワードで脆弱性を検索"""
        cache_key = f"search:{keyword}"
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        params = {
            "keyword": keyword,
            "rangeDatePublic": "n",  # 日付制限なし
            "rangeDatePublished": "n",
            "rangeDateFirstPublished": "n",
        }
        
        root = self._request("getVulnOverviewList", params)
        if root is None:
            return []
        
        results = []
        
        # 名前空間の処理
        namespaces = {
            "": "http://jvndb.jvn.jp/myjvn/Results",
            "status": "http://jvndb.jvn.jp/myjvn/Status",
            "sec": "http://jvn.jp/rss/mod_sec/3.0/",
            "marking": "http://data-marking.mitre.org/Marking-1",
            "tlpMarking": "http://data-marking.mitre.org/extensions/MarkingStructure#TLP-1",
            "atom": "http://www.w3.org/2005/Atom",
            "dc": "http://purl.org/dc/elements/1.1/",
        }
        
        # Vulndef要素を探す
        for item in root.iter():
            if "item" in item.tag.lower() or "entry" in item.tag.lower():
                vuln_info = self._parse_vuln_item(item, namespaces)
                if vuln_info:
                    results.append(vuln_info)
                    if len(results) >= max_results:
                        break
        
        self.cache[cache_key] = results
        return results
    
    def _parse_vuln_item(self, item: ET.Element, namespaces: Dict) -> Optional[Dict[str, Any]]:
        """脆弱性アイテムをパース"""
        vuln_info = {
            "id": "",
            "title": "",
            "description": "",
            "cvss_score": 0.0,
            "cvss_severity": "",
            "affected_versions": [],
            "published": "",
            "updated": "",
            "link": "",
        }
        
        for child in item:
            tag = child.tag.split("}")[-1].lower() if "}" in child.tag else child.tag.lower()
            text = child.text.strip() if child.text else ""
            
            if tag == "title":
                vuln_info["title"] = text
            elif tag == "link":
                href = child.get("href", "") or text
                if href:
                    vuln_info["link"] = href
            elif tag == "id":
                vuln_info["id"] = text
            elif tag in ("description", "summary"):
                vuln_info["description"] = text
            elif tag == "published" or tag == "issued":
                vuln_info["published"] = text[:10] if text else ""
            elif tag == "updated" or tag == "modified":
                vuln_info["updated"] = text[:10] if text else ""
            elif "cvss" in tag:
                # CVSSスコアを抽出
                score = child.get("score", "")
                if score:
                    try:
                        vuln_info["cvss_score"] = float(score)
                    except ValueError:
                        pass
                severity = child.get("severity", "")
                if severity:
                    vuln_info["cvss_severity"] = severity
                
                # 子要素からもスコアを探す
                for cvss_child in child:
                    cvss_tag = cvss_child.tag.split("}")[-1].lower() if "}" in cvss_child.tag else cvss_child.tag.lower()
                    if "score" in cvss_tag or "base" in cvss_tag:
                        try:
                            score_text = cvss_child.text.strip() if cvss_child.text else ""
                            if score_text:
                                vuln_info["cvss_score"] = float(score_text)
                        except ValueError:
                            pass
        
        # IDがない場合はタイトルから抽出を試みる
        if not vuln_info["id"] and vuln_info["title"]:
            jvn_match = re.search(r'(JVNDB-\d+-\d+|JVN#\d+|CVE-\d+-\d+)', vuln_info["title"])
            if jvn_match:
                vuln_info["id"] = jvn_match.group(1)
        
        # 有効なデータがあれば返す
        if vuln_info["title"] or vuln_info["id"]:
            return vuln_info
        return None
    
    def get_vuln_detail(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        """脆弱性の詳細を取得"""
        cache_key = f"detail:{vuln_id}"
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        params = {"vulnId": vuln_id}
        root = self._request("getVulnDetailInfo", params)
        
        if root is None:
            return None
        
        # 詳細情報をパース（簡易版）
        detail = {
            "id": vuln_id,
            "title": "",
            "description": "",
            "cvss_score": 0.0,
            "affected_versions": [],
            "solution": "",
        }
        
        for elem in root.iter():
            tag = elem.tag.split("}")[-1].lower() if "}" in elem.tag else elem.tag.lower()
            text = elem.text.strip() if elem.text else ""
            
            if tag == "title" and not detail["title"]:
                detail["title"] = text
            elif tag in ("description", "overview") and text:
                detail["description"] = text
            elif tag == "solution" and text:
                detail["solution"] = text
        
        self.cache[cache_key] = detail
        return detail


def normalize_software_name(name: str) -> str:
    """ソフトウェア名を正規化（検索用）"""
    # バージョン情報やファイル拡張子を除去
    name = re.sub(r'\.min$|\.js$|\.css$', '', name, flags=re.I)
    name = re.sub(r'[-_.]?\d+(\.\d+)*.*$', '', name)
    name = re.sub(r'[._-]+$', '', name)
    return name.strip()


def is_version_affected(version: str, vuln_title: str, vuln_desc: str) -> Tuple[bool, str]:
    """
    指定されたバージョンが脆弱性の影響を受けるか判定
    戻り値: (影響を受けるか, 判定理由)
    """
    if not version or version in ["不明", "検出"]:
        return True, "バージョン不明のため要確認"
    
    combined_text = f"{vuln_title} {vuln_desc}".lower()
    version_lower = version.lower()
    
    # バージョン範囲のパターン
    # "X.Y.Z より前", "X.Y.Z 未満", "X.Y.Z およびそれ以前"
    patterns = [
        (rf'{re.escape(version_lower)}', "該当バージョンが明記"),
        (rf'(\d+\.\d+(?:\.\d+)?)\s*(?:より前|未満|以前)', "バージョン範囲を確認"),
        (rf'すべてのバージョン|all\s*versions?', "全バージョン対象"),
    ]
    
    for pattern, reason in patterns:
        if re.search(pattern, combined_text, re.I):
            return True, reason
    
    return True, "詳細な影響範囲は要確認"


def is_software_match(software_name: str, vuln_title: str) -> bool:
    """
    脆弱性のタイトルに対象ソフトウェア名が含まれるか判定
    誤検出を防ぐため、タイトル内にソフトウェア名が明確に含まれるかチェック
    """
    if not vuln_title:
        return False
    
    # 正規化
    title_lower = vuln_title.lower()
    name_lower = software_name.lower().strip()
    
    # ソフトウェア名のバリエーションを生成
    # 例: "jquery-ui" -> ["jquery-ui", "jquery ui", "jqueryui"]
    name_variants = [
        name_lower,
        name_lower.replace("-", " "),
        name_lower.replace("-", ""),
        name_lower.replace("_", " "),
        name_lower.replace("_", ""),
        name_lower.replace(".", " "),
        name_lower.replace(".", ""),
    ]
    
    # 重複を除去
    name_variants = list(set(name_variants))
    
    for variant in name_variants:
        if len(variant) < 2:
            continue
        # 単語境界を考慮したマッチング
        # タイトル内に製品名として含まれているかチェック
        pattern = rf'\b{re.escape(variant)}\b'
        if re.search(pattern, title_lower):
            return True
    
    return False


def check_vulnerabilities(software_name: str, version: str, client: MyJVNClient) -> List[Dict[str, Any]]:
    """ソフトウェアの脆弱性をチェック"""

    # バージョンが不明な場合はスキップ
    if not version or version in ["不明", "検出", "unknown", "-"]:
        return []

    # jQuery/jQuery UI/WordPress/WP-Slimstatの場合は決め打ちデータでチェック（APIを使用しない）
    builtin_result = check_builtin_vuln(software_name, version)
    if builtin_result is not None:
        print(f"  決め打ちチェック: {software_name} v{version}", file=sys.stderr)
        return builtin_result
    
    # 検索用に名前を正規化
    search_name = normalize_software_name(software_name)
    
    if not search_name or len(search_name) < 2:
        return []
    
    print(f"  検索中: {search_name}", file=sys.stderr)
    
    # APIで検索
    vulns = client.search_vulnerabilities(search_name, max_results=30)
    
    # フィルタリング
    filtered_vulns = []
    for vuln in vulns:
        title = vuln.get("title", "")
        
        # タイトルにソフトウェア名が含まれるかチェック（誤検出除去）
        if not is_software_match(search_name, title):
            continue
        
        # バージョンの影響判定
        is_affected, reason = is_version_affected(
            version, 
            title, 
            vuln.get("description", "")
        )
        if is_affected:
            vuln["match_reason"] = reason
            filtered_vulns.append(vuln)
    
    return filtered_vulns


def process_excel(input_file: str, output_file: str, verify_ssl: bool = True):
    """Excelファイルを処理"""
    
    print(f"読み込み中: {input_file}", file=sys.stderr)
    wb = load_workbook(input_file)
    sheet = wb.active
    
    # ヘッダーを確認
    headers = [cell.value for cell in sheet[1]]
    print(f"ヘッダー: {headers}", file=sys.stderr)
    
    # 必要な列のインデックスを取得
    try:
        software_col = headers.index("ソフトウェア名") + 1
        version_col = headers.index("バージョン名") + 1
    except ValueError as e:
        print(f"Error: 必要な列が見つかりません: {e}", file=sys.stderr)
        sys.exit(1)
    
    # 新しい列を追加
    max_col = sheet.max_column
    vuln_col = max_col + 1
    risk_col = max_col + 2
    detail_col = max_col + 3
    
    # ヘッダーを追加
    sheet.cell(row=1, column=vuln_col, value="脆弱性")
    sheet.cell(row=1, column=risk_col, value="リスクレベル")
    sheet.cell(row=1, column=detail_col, value="詳細/対象バージョン")
    
    # ヘッダーのスタイル
    for col in [vuln_col, risk_col, detail_col]:
        cell = sheet.cell(row=1, column=col)
        cell.font = Font(bold=True)
        cell.fill = PatternFill(start_color="CCE5FF", end_color="CCE5FF", fill_type="solid")
    
    # APIクライアント
    client = MyJVNClient(verify_ssl=verify_ssl)
    
    # 処理済みソフトウェアのキャッシュ
    processed_cache: Dict[str, List[Dict]] = {}
    
    # 各行を処理
    total_rows = sheet.max_row - 1
    for row_idx in range(2, sheet.max_row + 1):
        software_name = sheet.cell(row=row_idx, column=software_col).value
        version = sheet.cell(row=row_idx, column=version_col).value
        
        if not software_name:
            continue
        
        progress = row_idx - 1
        print(f"[{progress}/{total_rows}] 処理中: {software_name} (v{version})", file=sys.stderr)
        
        # バージョンが不明な場合は判定対象外
        version_str = str(version) if version else ""
        if not version_str or version_str in ["不明", "検出", "unknown", "-"]:
            sheet.cell(row=row_idx, column=vuln_col, value="判定対象外")
            sheet.cell(row=row_idx, column=risk_col, value="-")
            sheet.cell(row=row_idx, column=detail_col, value="バージョン不明のため判定できません")
            continue
        
        # キャッシュをチェック
        cache_key = f"{software_name}:{version_str}"
        if cache_key in processed_cache:
            vulns = processed_cache[cache_key]
        else:
            vulns = check_vulnerabilities(str(software_name), version_str, client)
            processed_cache[cache_key] = vulns
            time.sleep(REQUEST_INTERVAL)  # API制限対策
        
        if vulns:
            # 最も深刻な脆弱性を取得
            max_cvss = max(v.get("cvss_score", 0) for v in vulns)
            
            # 脆弱性情報をまとめる
            vuln_ids = [v.get("id", "") or v.get("title", "")[:30] for v in vulns[:5]]
            vuln_text = ", ".join(filter(None, vuln_ids))
            if len(vulns) > 5:
                vuln_text += f" 他{len(vulns)-5}件"
            
            # 詳細情報
            detail_texts = []
            for v in vulns[:3]:
                title = v.get("title", "")[:50]
                if title:
                    detail_texts.append(title)
            detail_text = "; ".join(detail_texts)
            
            # リスクレベル
            risk_level = get_risk_level(max_cvss)
            risk_color = get_risk_color(max_cvss)
            
            # セルに書き込み
            sheet.cell(row=row_idx, column=vuln_col, value=vuln_text)
            
            risk_cell = sheet.cell(row=row_idx, column=risk_col, value=risk_level)
            risk_cell.fill = PatternFill(start_color=risk_color, end_color=risk_color, fill_type="solid")
            
            sheet.cell(row=row_idx, column=detail_col, value=detail_text)
        else:
            sheet.cell(row=row_idx, column=vuln_col, value="検出なし")
            sheet.cell(row=row_idx, column=risk_col, value="-")
            sheet.cell(row=row_idx, column=detail_col, value="")
    
    # 列幅を調整
    sheet.column_dimensions[sheet.cell(row=1, column=vuln_col).column_letter].width = 40
    sheet.column_dimensions[sheet.cell(row=1, column=risk_col).column_letter].width = 18
    sheet.column_dimensions[sheet.cell(row=1, column=detail_col).column_letter].width = 60
    
    # 保存
    wb.save(output_file)
    print(f"\n結果を保存しました: {output_file}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description='ExcelのソフトウェアリストをMyJVN APIで脆弱性検証します',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用例:
  python vuln_checker.py input.xlsx
  python vuln_checker.py input.xlsx -o result.xlsx
  python vuln_checker.py input.xlsx -k  # SSL検証スキップ
        """
    )
    parser.add_argument('input', help='入力Excelファイル')
    parser.add_argument('-o', '--output', help='出力ファイル名（省略時は入力ファイル名_vuln.xlsx）')
    parser.add_argument('-k', '--insecure', action='store_true', 
                        help='SSL証明書の検証をスキップ')
    
    args = parser.parse_args()
    
    # 出力ファイル名
    if args.output:
        output_file = args.output
    else:
        base_name = args.input.rsplit('.', 1)[0]
        output_file = f"{base_name}_vuln.xlsx"
    
    process_excel(args.input, output_file, verify_ssl=not args.insecure)


if __name__ == "__main__":
    main()
