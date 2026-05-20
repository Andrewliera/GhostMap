from collections import deque
from urllib.parse import urlparse, urlunparse
from typing import Optional, Set
# ✅ REMOVED: from typing import Literal (not needed for Python 3.8)


class URLQueue:
    def __init__(self, base_url: str) -> None:
        # Normalize base URL (strip fragment)
        self.base_url: str = self.normalize(base_url)
        self.base_domain: str = urlparse(self.base_url).netloc
        self.queue: deque = deque([self.base_url])
        self.visited: Set[str] = set()

    def normalize(self, url: str) -> str:
        """Strip fragments (#anchors) and trailing slashes"""
        parsed = urlparse(url)
        # Remove fragment (#home, #about, etc.)
        cleaned = urlunparse(parsed._replace(fragment=""))
        return cleaned.rstrip("/")

    def add(self, url: str) -> None:
        # Normalize URL before adding
        url = self.normalize(url)
        parsed = urlparse(url)

        if parsed.netloc != self.base_domain:
            return

        if url not in self.visited:
            self.queue.append(url)

    def get(self) -> Optional[str]:
        if not self.queue:
            return None
        return self.queue.popleft()

    def mark_visited(self, url: str) -> None:
        # Normalize before marking visited
        url = self.normalize(url)
        self.visited.add(url)

    def has_items(self) -> bool:
        return len(self.queue) > 0
