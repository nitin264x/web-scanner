import urllib.parse

import colorama
import requests
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

class Crawler:
    def __init__(self, target_url, max_depth=2):
        self.target_url = target_url
        self.max_depth = max_depth
        self.visited_urls = set()

    def crawl(self, url, depth=0):
        if depth > self.max_depth or url in self.visited_urls:
            return
        try:
            print(f"{colorama.Fore.YELLOW}[*] Crawling: {url}")
            self.visited_urls.add(url)
            response = self.session.get(url, verify=False, timeout=5)
            soup = BeautifulSoup(response.text, 'html.parser')
            for link in soup.find_all('a', href=True):
                next_url = urllib.parse.urljoin(url, link['href'])
                if next_url.startswith(self.target_url):
                    self.crawl(next_url.split('#')[0], depth + 1)
        except Exception as e:
            print(f"{colorama.Fore.RED}[!] Error crawling {url}: {e}")
