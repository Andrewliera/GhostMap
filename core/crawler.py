from playwright.sync_api import sync_playwright
from .queue import URLQueue
from .extractor import Extractor
from .scope import Scope
from .auth import redact_headers, redact_post_data as _redact_post_data


class GhostCrawler:
    def __init__(self, base_url, limit=10, timeout_ms=7000, scope=None, auth_headers=None):
        self.queue = URLQueue(base_url)
        self.extractor = Extractor(base_url)
        self.limit = limit
        self.timeout_ms = timeout_ms
        self.scope = scope or Scope.permissive()
        self.auth_headers = auth_headers or {}
        self.results = []

        # store network calls
        self.network_calls = []
        # links the gate rejected — useful for transparency in reports
        self.skipped_out_of_scope = []

    def crawl(self):
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context_kwargs = {}
            if self.auth_headers:
                context_kwargs["extra_http_headers"] = self.auth_headers
            context = browser.new_context(**context_kwargs)
            page = context.new_page()

            #  HOOK NETWORK REQUESTS
            page.on("request", self.handle_request)
            page.on("response", self.handle_response)

            count = 0
            timeouts = 0
            max_timeouts = 5

            while self.queue.has_items() and count < self.limit:
                url = self.queue.get()

                if url is None:
                    continue

                if url in self.queue.visited:
                    continue

                print(f"[+] {url}")
                self.queue.mark_visited(url)

                try:
                    page.goto(url, timeout=self.timeout_ms, wait_until="commit")

                    #  wait for JS network activity
                    page.wait_for_timeout(1000)

                    try:
                        html = page.content()
                    except Exception:
                        html = ""
                    title = page.title()
                    data = self.extractor.extract(html, current_url=url)

                    self.results.append(
                        {
                            "url": url,
                            "title": title,
                            "html": html,
                            **data,
                        }
                    )

                    for link in data["links"]:
                        if not self.scope.is_in_scope(link):
                            self.skipped_out_of_scope.append(
                                {
                                    "url": link,
                                    "reason": self.scope.reason_blocked(link),
                                }
                            )
                            continue
                        self.queue.add(link)

                except Exception as e:
                    print(f"[-] {e}")

                    if "Timeout" in str(e):
                        timeouts += 1

                        if timeouts >= max_timeouts:
                            print("[!] Exceeded Timeout Limit, stopping crawl")
                            break

                count += 1

            context.close()
            browser.close()

        return self.results

    # 🔥 NEW METHODS

    def handle_request(self, request):
        try:
            post_data = request.post_data
        except Exception:
            post_data = None

        self.network_calls.append(
            {
                "type": "request",
                "url": request.url,
                "method": request.method,
                "headers": redact_headers(request.headers),
                "post_data": _redact_post_data(post_data),
                "resource_type": request.resource_type,
            }
        )

    def handle_response(self, response):
        headers = response.headers
        content_type = headers.get("content-type", "")

        body_preview = ""

        try:
            if any(
                x in content_type
                for x in ["application/json", "text/plain", "text/html"]
            ):
                text = response.text()
                body_preview = text[:1000]
        except Exception:
            body_preview = ""

        self.network_calls.append(
            {
                "type": "response",
                "url": response.url,
                "status": response.status,
                "headers": redact_headers(headers),
                "content_type": content_type,
                "body_preview": body_preview,
            }
        )

    def normalize(self, url):
        return url.rstrip("/")
