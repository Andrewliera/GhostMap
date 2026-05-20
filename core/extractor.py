from urllib.parse import urljoin, urldefrag
from bs4 import BeautifulSoup
import re


class Extractor:
    def __init__(self, base_url):
        self.base_url = base_url

    def extract(self, html, current_url=None):
        soup = BeautifulSoup(html, "html.parser")
        page_url = current_url or self.base_url

        return {
            "links": self.get_links(soup, page_url),
            "forms": self.get_forms(soup, page_url),
            "scripts": self.get_scripts(soup, page_url),
            "apis": self.get_api_calls(html),
        }

    def clean_url(self, url):
        return urldefrag(url)[0]

    def get_links(self, soup, page_url):
        links = []
        for a in soup.find_all("a", href=True):
            full_url = urljoin(page_url, a["href"])
            links.append(self.clean_url(full_url))
        return links

    def get_forms(self, soup, page_url):
        forms = []
        for f in soup.find_all("form"):
            action = f.get("action") or page_url
            full_action = urljoin(page_url, action)
            forms.append(
                {
                    "action": self.clean_url(full_action),
                    "method": f.get("method", "GET").upper(),
                }
            )
        return forms

    def get_api_calls(self, html):
        pattern = r"(fetch|axios)\(['\"](.*?)['\"]"
        matches = re.findall(pattern, html)
        return [m[1] for m in matches]

    def get_scripts(self, soup, page_url):
        scripts = []

        for script in soup.find_all("script", src=True):
            full_url = urljoin(page_url, script["src"])
            scripts.append(self.clean_url(full_url))

        return scripts
