#!/usr/bin/env python3
"""
Web Version Checker - JS/CSS/CMSのバージョンを検出して脆弱性検証に活用するツール

使用方法:
    python web_version_checker.py <URL> [-o OUTPUT_FILE]

出力形式:
    CSV形式（サイト名,URL,ソフトウェア名,バージョン名）
"""

import sys
import re
import csv
import io
import argparse
from urllib.parse import urljoin, urlparse
from typing import Optional, List, Tuple, Dict
import requests
from bs4 import BeautifulSoup


# ユーザーエージェント
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# リクエストタイムアウト（秒）
REQUEST_TIMEOUT = 30

# ファイル内容の読み取り上限（バイト）- 先頭部分のみ確認
CONTENT_READ_LIMIT = 8192


class WebVersionChecker:
    """Webサイトで使用されているJS/CSS/CMSのバージョンを検出するクラス"""
    
    def __init__(self, url: str, verify_ssl: bool = True):
        self.url = url
        self.parsed_url = urlparse(url)
        self.base_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.session.verify = verify_ssl
        self.html_content: Optional[str] = None
        self.site_name: str = ""
        self.results: List[Dict[str, str]] = []
        self.checked_urls: set = set()
    
    def fetch_url(self, url: str, limit: Optional[int] = None) -> Optional[str]:
        """指定されたURLからコンテンツを取得"""
        try:
            response = self.session.get(url, timeout=REQUEST_TIMEOUT, stream=limit is not None)
            response.raise_for_status()
            if limit:
                # 先頭部分のみ取得
                content = response.raw.read(limit).decode('utf-8', errors='ignore')
                return content
            return response.text
        except requests.RequestException as e:
            print(f"# Warning: Failed to fetch {url}: {e}", file=sys.stderr)
            return None
        except Exception as e:
            print(f"# Warning: Error processing {url}: {e}", file=sys.stderr)
            return None
    
    def fetch_html(self) -> bool:
        """トップページのHTMLを取得"""
        self.html_content = self.fetch_url(self.url)
        return self.html_content is not None
    
    def parse_site_name(self, soup: BeautifulSoup) -> str:
        """サイト名（titleタグ）を取得"""
        title_tag = soup.find("title")
        if title_tag and title_tag.string:
            return title_tag.string.strip()
        return self.parsed_url.netloc
    
    def resolve_url(self, href: str) -> str:
        """相対URLを絶対URLに変換"""
        if href.startswith("//"):
            return f"{self.parsed_url.scheme}:{href}"
        return urljoin(self.url, href)
    
    def extract_name_from_url(self, url: str) -> str:
        """URLからファイル名（ライブラリ名）を抽出"""
        parsed = urlparse(url)
        path = parsed.path
        # ファイル名を取得
        filename = path.split("/")[-1] if "/" in path else path
        # 拡張子と.minなどを除去
        name = re.sub(r'(\.min|\.slim|\.bundle|\.pack|\.prod|\.production)?\.(?:js|css)$', '', filename, flags=re.IGNORECASE)
        # バージョン部分を除去してライブラリ名を取得
        name = re.sub(r'[-._]v?\d+(\.\d+)*[-._\w]*$', '', name)
        name = re.sub(r'@\d+(\.\d+)*.*$', '', name)
        return name if name else filename
    
    def extract_version_from_filename(self, url: str) -> Optional[str]:
        """ファイル名/URLからバージョンを抽出"""
        # まずクエリパラメータをチェック（WordPress等でよく使われる）
        parsed = urlparse(url)
        if parsed.query:
            query_patterns = [
                r'ver=(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)',
                r'version=(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)',
                r'v=(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)',
            ]
            for pattern in query_patterns:
                match = re.search(pattern, parsed.query, re.IGNORECASE)
                if match:
                    return match.group(1)
        
        patterns = [
            # 標準的なパターン: name-1.2.3.min.js, name_1.2.3.js, name.1.2.3.js
            r'[-._]v?(\d+\.\d+(?:\.\d+)?(?:[-._]?(?:alpha|beta|rc|pre|dev|stable|final|release|build)?[-._]?\d*)?)\s*(?:\.min|\.slim|\.bundle|\.pack|\.prod|\.production)?\.(?:js|css)',
            # CDNパターン: @1.2.3
            r'@(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)',
            # パスにバージョンが含まれる: /1.2.3/, /v1.2.3/
            r'/v?(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)/',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, url, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
    
    def extract_version_from_content(self, content: str) -> List[Tuple[str, str]]:
        """
        ファイル内容の先頭コメントからライブラリ名とバージョンを抽出
        多くのライブラリは先頭に以下のようなコメントを含む:
        - /*! Library Name v1.2.3 */
        - /** Library Name - v1.2.3 */
        - // Library Name 1.2.3
        """
        results = []
        found = set()
        
        # 汎用的なバージョン検出パターン
        patterns = [
            # /*! Name v1.2.3 */ または /*! Name 1.2.3 */
            r'/\*!?\s*\*?\s*([A-Za-z][A-Za-z0-9\s._-]{0,50}?)\s+[-vV]?\s*(\d+\.\d+(?:\.\d+)?(?:[-._]?\w+)?)',
            # /** @version 1.2.3 */ with preceding name
            r'/\*\*[\s\S]*?(?:@name|@module|@package)\s+([A-Za-z][A-Za-z0-9._-]+)[\s\S]*?(?:@version)\s+v?(\d+\.\d+(?:\.\d+)?)',
            # * Name - v1.2.3 (JSDocスタイル)
            r'\*\s*([A-Za-z][A-Za-z0-9\s._-]{0,50}?)\s*[-–]\s*v?(\d+\.\d+(?:\.\d+)?)',
            # // Name v1.2.3
            r'//\s*([A-Za-z][A-Za-z0-9\s._-]{0,50}?)\s+v(\d+\.\d+(?:\.\d+)?)',
            # name: "1.2.3" または "name": "1.2.3" (package.jsonスタイル)
            r'["\']?name["\']?\s*:\s*["\']([A-Za-z][A-Za-z0-9._-]+)["\'][\s\S]{0,100}?["\']?version["\']?\s*:\s*["\'](\d+\.\d+(?:\.\d+)?)["\']',
            # VERSION = "1.2.3" パターン（前後の行からライブラリ名を推測）
            r'([A-Za-z][A-Za-z0-9_]+)\.VERSION\s*=\s*["\'](\d+\.\d+(?:\.\d+)?)["\']',
            # version: "1.2.3" 単独（ライブラリ名は不明）
            r'(?:^|[\s{,])version\s*[:=]\s*["\'](\d+\.\d+(?:\.\d+)?)["\']',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                groups = match.groups()
                if len(groups) >= 2:
                    name = groups[0].strip()
                    version = groups[1].strip()
                    # 名前のクリーンアップ
                    name = re.sub(r'\s+', ' ', name)
                    name = name.strip(' -_*/')
                    if name and version and len(name) <= 50 and name.lower() not in found:
                        # 明らかに無効な名前を除外
                        if not re.match(r'^(http|https|www|the|and|for|with|this|that|from)$', name, re.I):
                            found.add(name.lower())
                            results.append((name, version))
                elif len(groups) == 1:
                    # バージョンのみの場合
                    version = groups[0].strip()
                    if version and ("unknown", version) not in results:
                        results.append(("(embedded)", version))
        
        return results
    
    def detect_cms_and_generator(self, html_content: str, soup: BeautifulSoup) -> List[Tuple[str, str]]:
        """HTMLからCMS/ジェネレーターを検出"""
        results = []
        found = set()
        
        # metaタグのgeneratorを確認
        generator_meta = soup.find("meta", attrs={"name": re.compile(r"generator", re.I)})
        if generator_meta:
            content = generator_meta.get("content", "")
            if content:
                # バージョンを抽出
                version_match = re.search(r'(\d+\.\d+(?:\.\d+)?)', content)
                version = version_match.group(1) if version_match else "検出"
                name = re.sub(r'\s*\d+\.\d+.*$', '', content).strip()
                if name and name.lower() not in found:
                    found.add(name.lower())
                    results.append((name, version))
        
        # 特徴的なパターンからCMSを推測
        cms_patterns = [
            (r'wp-content|wp-includes', "WordPress"),
            (r'sites/(?:default|all)/(?:files|themes|modules)', "Drupal"),
            (r'/media/jui/|/media/system/', "Joomla"),
            (r'cdn\.shopify\.com|Shopify\.theme', "Shopify"),
            (r'/static/version\d+/|Mage\.Cookies', "Magento"),
            (r'static\.wixstatic\.com|wix-code-', "Wix"),
            (r'static\d*\.squarespace\.com', "Squarespace"),
            (r'_next/static|__NEXT_DATA__', "Next.js"),
            (r'/_nuxt/|__NUXT__', "Nuxt.js"),
            (r'/typo3conf/|/typo3temp/', "TYPO3"),
            (r'concrete/themes|concrete/blocks', "Concrete5"),
        ]
        
        for pattern, name in cms_patterns:
            if re.search(pattern, html_content, re.I) and name.lower() not in found:
                found.add(name.lower())
                results.append((name, "検出"))
        
        return results
    
    def add_result(self, resource_url: str, software_name: str, version: str):
        """結果を追加（重複排除）"""
        # 同じソフトウェアと同じバージョンは追加しない
        key = (software_name.lower(), version)
        existing = [(r["ソフトウェア名"].lower(), r["バージョン名"]) for r in self.results]
        if key not in existing:
            self.results.append({
                "サイト名": self.site_name,
                "URL": resource_url,
                "ソフトウェア名": software_name,
                "バージョン名": version
            })
    
    def process_resource(self, resource_url: str):
        """JS/CSSリソースを処理してバージョンを検出"""
        if resource_url in self.checked_urls:
            return
        self.checked_urls.add(resource_url)
        
        # URLからライブラリ名を抽出
        lib_name = self.extract_name_from_url(resource_url)
        
        # ファイル名からバージョンを検出
        version = self.extract_version_from_filename(resource_url)
        if version:
            self.add_result(resource_url, lib_name, version)
            return
        
        # ファイル名から検出できない場合はコンテンツの先頭を取得
        content = self.fetch_url(resource_url, limit=CONTENT_READ_LIMIT)
        if content:
            content_results = self.extract_version_from_content(content)
            if content_results:
                for name, ver in content_results:
                    # コンテンツから名前が取得できた場合はそれを使用
                    if name != "(embedded)":
                        self.add_result(resource_url, name, ver)
                    else:
                        self.add_result(resource_url, lib_name, ver)
            else:
                # バージョンが検出できなかった場合も記録（バージョン不明として）
                self.add_result(resource_url, lib_name, "不明")
    
    def run(self) -> List[Dict[str, str]]:
        """メイン処理を実行"""
        # HTMLを取得
        if not self.fetch_html():
            print(f"# Error: Failed to fetch {self.url}", file=sys.stderr)
            return []
        
        # HTMLをパース
        soup = BeautifulSoup(self.html_content, "lxml")
        self.site_name = self.parse_site_name(soup)
        
        # CMS/ジェネレーターを検出
        cms_results = self.detect_cms_and_generator(self.html_content, soup)
        for cms_name, version in cms_results:
            self.add_result(self.url, cms_name, version)
        
        # scriptタグを処理
        for script in soup.find_all("script", src=True):
            src = script.get("src")
            if src:
                resource_url = self.resolve_url(src)
                self.process_resource(resource_url)
        
        # linkタグ（CSS）を処理
        for link in soup.find_all("link", rel="stylesheet"):
            href = link.get("href")
            if href:
                resource_url = self.resolve_url(href)
                self.process_resource(resource_url)
        
        # インラインスクリプトからもバージョンを検出
        for script in soup.find_all("script", src=False):
            if script.string:
                content_results = self.extract_version_from_content(script.string)
                for name, version in content_results:
                    if name != "(embedded)":
                        self.add_result(self.url + " (inline)", name, version)
        
        # インラインスタイルからもバージョンを検出
        for style in soup.find_all("style"):
            if style.string:
                content_results = self.extract_version_from_content(style.string)
                for name, version in content_results:
                    if name != "(embedded)":
                        self.add_result(self.url + " (inline)", name, version)
        
        return self.results


def output_csv(results: List[Dict[str, str]], output_file: Optional[str] = None):
    """結果をCSV形式で出力"""
    output = io.StringIO()
    fieldnames = ["サイト名", "URL", "ソフトウェア名", "バージョン名"]
    writer = csv.DictWriter(output, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    for row in results:
        writer.writerow(row)
    
    csv_content = output.getvalue()
    
    if output_file:
        with open(output_file, 'w', encoding='utf-8', newline='') as f:
            f.write(csv_content)
        print(f"結果を {output_file} に出力しました", file=sys.stderr)
    else:
        print(csv_content, end="")


def main():
    parser = argparse.ArgumentParser(
        description='Webサイトで使用されているJS/CSS/CMSのバージョンを検出します',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用例:
  python web_version_checker.py https://example.com
  python web_version_checker.py -o result.csv https://example.com
        """
    )
    parser.add_argument('url', help='検査対象のURL')
    parser.add_argument('-o', '--output', help='出力ファイル名（省略時は標準出力）')
    parser.add_argument('-k', '--insecure', action='store_true', help='SSL証明書の検証をスキップ')
    
    # parse_intermixed_args で引数の順序を柔軟に
    args = parser.parse_intermixed_args()
    
    # URLの前後の空白（全角含む）を除去
    url = args.url.strip().strip('\u3000')
    
    # URLのバリデーション
    if not url.startswith(("http://", "https://")):
        print("Error: URL must start with http:// or https://", file=sys.stderr)
        sys.exit(1)
    
    # SSL検証をスキップする場合は警告を出力
    if args.insecure:
        print("# Warning: SSL証明書の検証をスキップします", file=sys.stderr)
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    checker = WebVersionChecker(url, verify_ssl=not args.insecure)
    results = checker.run()
    
    if results:
        output_csv(results, args.output)
    else:
        print("# No libraries/CMS detected", file=sys.stderr)


if __name__ == "__main__":
    main()
