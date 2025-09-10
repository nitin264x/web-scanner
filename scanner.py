import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import colorama
import requests
from bs4 import BeautifulSoup

# Disable insecure request warnings
requests.packages.urllib3.disable_warnings()

class WebSecurityScanner:
    def __init__(self, target_url: str, max_depth: int = 2):
        self.target_url = target_url.rstrip('/')
        self.max_depth = max_depth
        self.visited_urls = set()
        self.vulnerabilities = []
        self.session = requests.Session()
        colorama.init(autoreset=True)

    def crawl(self, url: str, depth: int = 0):
        if depth > self.max_depth or url in self.visited_urls:
            return
        try:
            print(f"{colorama.Fore.YELLOW}[*] Crawling: {url} (depth {depth})")
            self.visited_urls.add(url)
            response = self.session.get(url, verify=False, timeout=5)
            soup = BeautifulSoup(response.text, 'html.parser')
            for link in soup.find_all('a', href=True):
                next_url = urllib.parse.urljoin(url, link['href'])
                # Only crawl URLs within the initial domain
                if next_url.startswith(self.target_url):
                    self.crawl(next_url.split('#')[0], depth + 1)
        except Exception as e:
            print(f"{colorama.Fore.RED}[!] Error crawling {url}: {e}")

    def check_sql_injection(self, url: str):
        sql_payloads = ["'", "1' OR '1'='1", "' OR 1=1--", "' UNION SELECT NULL--"]
        try:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            if not params:
                return
            for param in params:
                for payload in sql_payloads:
                    test_url = url.replace(f"{param}={params[param][0]}", f"{param}={payload}")
                    response = self.session.get(test_url, verify=False, timeout=5)
                    errors = ['sql', 'mysql', 'syntax error', 'sqlite', 'postgresql', 'oracle']
                    if any(err in response.text.lower() for err in errors):
                        self.report_vulnerability({
                            'type': 'SQL Injection',
                            'url': url,
                            'parameter': param,
                            'payload': payload
                        })
        except Exception as e:
            print(f"{colorama.Fore.RED}[!] Error SQLi test {url}: {e}")

    def check_xss(self, url: str):
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')"
        ]
        try:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            if not params:
                return
            for param in params:
                for payload in xss_payloads:
                    test_url = url.replace(f"{param}={params[param][0]}", f"{param}={urllib.parse.quote(payload)}")
                    response = self.session.get(test_url, verify=False, timeout=5)
                    if payload in response.text:
                        self.report_vulnerability({
                            'type': 'Cross-Site Scripting (XSS)',
                            'url': url,
                            'parameter': param,
                            'payload': payload
                        })
        except Exception as e:
            print(f"{colorama.Fore.RED}[!] Error XSS test {url}: {e}")

    def check_sensitive_info(self, url: str):
        patterns = {
            'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'phone': r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'api_key': r'api[_-]?key[_-]?([\'\"|`])?([a-zA-Z0-9]{20,})'
        }
        try:
            response = self.session.get(url, verify=False, timeout=5)
            for info_type, pattern in patterns.items():
                matches = re.findall(pattern, response.text)
                for match in matches:
                    self.report_vulnerability({
                        'type': 'Sensitive Info Exposure',
                        'url': url,
                        'info_type': info_type,
                        'pattern': match if isinstance(match, str) else match[0]
                    })
        except Exception as e:
            print(f"{colorama.Fore.RED}[!] Error sensitive info test {url}: {e}")

    def scan(self):
        print(f"{colorama.Fore.CYAN}== Starting scan: {self.target_url} ==")
        self.crawl(self.target_url)
        if not self.visited_urls:
            print(f"{colorama.Fore.RED}[!] No URLs found. Check the target or your network.")
        else:
            print(f"{colorama.Fore.GREEN}Crawled {len(self.visited_urls)} URLs. Starting vulnerability checks...")
        with ThreadPoolExecutor(max_workers=5) as executor:
            for url in self.visited_urls:
                executor.submit(self.check_sql_injection, url)
                executor.submit(self.check_xss, url)
                executor.submit(self.check_sensitive_info, url)
        print(f"{colorama.Fore.CYAN}== Scan Complete! ==")
        print(f"Total URLs scanned: {len(self.visited_urls)}")
        print(f"Vulnerabilities found: {len(self.vulnerabilities)}")

    def report_vulnerability(self, vuln: dict):
        self.vulnerabilities.append(vuln)
        print(f"{colorama.Fore.RED}[VULNERABILITY FOUND]")
        for k, v in vuln.items():
            print(f"{k}: {v}")
        print("-" * 40)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scanner.py <target_url>")
        sys.exit(1)
    target_url = sys.argv[1]
    scanner = WebSecurityScanner(target_url)
    scanner.scan()
