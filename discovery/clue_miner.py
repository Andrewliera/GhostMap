import re
from typing import Any, Dict, List, Set


class ClueMiner:
    DISCOVERY_TERMS = {
        "environment": {
            "dev",
            "debug",
            "staging",
            "preview",
            "beta",
            "alpha",
            "qa",
            "test",
            "canary",
            "sandbox",
            "demo",
        },
        "privileged_surface": {
            "admin",
            "internal",
            "staff",
            "employee",
            "partner",
            "vendor",
            "merchant",
            "ops",
            "console",
            "dashboard",
            "portal",
        },
        "tooling": {
            "tools",
            "devtools",
            "inspector",
            "diag",
            "diagnostics",
            "logs",
            "trace",
            "metrics",
            "monitor",
            "status",
            "health",
        },
        "feature_flags": {
            "feature",
            "flag",
            "flags",
            "featureflag",
            "feature_flag",
            "experiment",
            "experiments",
            "rollout",
            "lab",
            "labs",
        },
        "route_words": {
            "hidden",
            "secret",
            "bonus",
            "easter",
            "easteregg",
        },
    }

    BONUS_TERMS = {
        "konami",
        "tetris",
    }

    ROUTE_PATTERN = re.compile(
        r'(?:"|\')('
        r"/[a-zA-Z0-9_\-./#?=&]+"
        r')(?:"|\')'
    )

    QUERY_FLAG_PATTERN = re.compile(
        r"([?&])([a-zA-Z_][a-zA-Z0-9_\-]{1,40})=([a-zA-Z0-9_\-]{0,40})"
    )

    STORAGE_PATTERN = re.compile(
        r'(localStorage|sessionStorage)\.(?:setItem|getItem)\(\s*["\']([a-zA-Z0-9_\-:.]+)["\']'
    )

    FLAG_NAME_PATTERN = re.compile(
        r"\b("
        r"featureFlags?|feature_flag|featureFlag|"
        r"isInternal|isEmployee|isStaff|isAdmin|"
        r"debugMode|previewMode|betaMode|"
        r"experiments?|rollouts?|canary"
        r")\b",
        re.IGNORECASE,
    )

    COMMENT_PATTERN = re.compile(r"<!--(.*?)-->", re.DOTALL)
    WORD_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9_\-]{2,}")

    INTERACTION_PATTERNS = {
        "keyboard_listener": [
            'addEventListener("keydown"',
            "addEventListener('keydown'",
            'addEventListener("keyup"',
            "addEventListener('keyup'",
            'addEventListener("keypress"',
            "addEventListener('keypress'",
            "keydown",
            "keyup",
            "keypress",
            "ArrowUp",
            "ArrowDown",
            "ArrowLeft",
            "ArrowRight",
        ],
        "pointer_interaction": [
            'addEventListener("click"',
            "addEventListener('click'",
            'addEventListener("dblclick"',
            "addEventListener('dblclick'",
            'addEventListener("contextmenu"',
            "addEventListener('contextmenu'",
            'addEventListener("mouseover"',
            "addEventListener('mouseover'",
            'addEventListener("mouseenter"',
            "addEventListener('mouseenter'",
        ],
        "touch_interaction": [
            'addEventListener("touchstart"',
            "addEventListener('touchstart'",
            'addEventListener("touchend"',
            "addEventListener('touchend'",
        ],
    }

    NAVIGATION_PATTERNS = [
        "window.location",
        "location.href",
        "router.push",
        "navigate(",
        "history.pushState",
        "window.open(",
    ]

    def mine_page(self, page: Dict[str, Any]) -> Dict[str, Any]:
        html = page.get("html", "") or ""
        url = page.get("url", "")

        route_clues: Set[str] = set()
        keyword_clues: Set[str] = set()
        interaction_clues: Set[str] = set()
        navigation_clues: Set[str] = set()
        flag_clues: Set[str] = set()
        storage_clues: Set[str] = set()
        query_clues: Set[str] = set()
        evidence: List[str] = []

        # lower_html = html.lower()

        # Route-like strings
        for match in self.ROUTE_PATTERN.findall(html):
            if self._looks_like_candidate_route(match):
                route_clues.add(match)
                evidence.append(f"route clue '{match}' found in source")

        # HTML comments
        comments = self.COMMENT_PATTERN.findall(html)
        for comment in comments:
            comment_results = self._mine_text_block(comment, source="HTML comment")
            route_clues.update(comment_results["route_clues"])
            keyword_clues.update(comment_results["keyword_clues"])
            interaction_clues.update(comment_results["interaction_clues"])
            navigation_clues.update(comment_results["navigation_clues"])
            flag_clues.update(comment_results["flag_clues"])
            storage_clues.update(comment_results["storage_clues"])
            query_clues.update(comment_results["query_clues"])
            evidence.extend(comment_results["evidence"])

        # Main HTML/source block
        source_results = self._mine_text_block(html, source="page source")
        route_clues.update(source_results["route_clues"])
        keyword_clues.update(source_results["keyword_clues"])
        interaction_clues.update(source_results["interaction_clues"])
        navigation_clues.update(source_results["navigation_clues"])
        flag_clues.update(source_results["flag_clues"])
        storage_clues.update(source_results["storage_clues"])
        query_clues.update(source_results["query_clues"])
        evidence.extend(source_results["evidence"])

        # Deduplicate evidence while preserving order
        deduped_evidence = list(dict.fromkeys(evidence))

        return {
            "url": url,
            "route_clues": sorted(route_clues),
            "keyword_clues": sorted(keyword_clues),
            "interaction_clues": sorted(interaction_clues),
            "navigation_clues": sorted(navigation_clues),
            "flag_clues": sorted(flag_clues),
            "storage_clues": sorted(storage_clues),
            "query_clues": sorted(query_clues),
            "evidence": deduped_evidence,
        }

    def mine(self, pages: List[Dict[str, Any]]) -> Dict[str, Any]:
        page_results = [self.mine_page(page) for page in pages]

        return {
            "pages": page_results,
            "route_clues": sorted(
                {route for result in page_results for route in result["route_clues"]}
            ),
            "keyword_clues": sorted(
                {kw for result in page_results for kw in result["keyword_clues"]}
            ),
            "interaction_clues": sorted(
                {
                    clue
                    for result in page_results
                    for clue in result["interaction_clues"]
                }
            ),
            "navigation_clues": sorted(
                {clue for result in page_results for clue in result["navigation_clues"]}
            ),
            "flag_clues": sorted(
                {clue for result in page_results for clue in result["flag_clues"]}
            ),
            "storage_clues": sorted(
                {clue for result in page_results for clue in result["storage_clues"]}
            ),
            "query_clues": sorted(
                {clue for result in page_results for clue in result["query_clues"]}
            ),
            "evidence": [
                item for result in page_results for item in result["evidence"]
            ],
        }

    def _mine_text_block(self, text: str, source: str) -> Dict[str, Any]:
        lower_text = text.lower()

        route_clues = set()
        keyword_clues = set()
        interaction_clues = set()
        navigation_clues = set()
        flag_clues = set()
        storage_clues = set()
        query_clues = set()
        evidence: list[str] = []

        # Categorized keyword discovery
        for word in self.WORD_PATTERN.findall(text):
            lower_word = word.lower()

            for category, terms in self.DISCOVERY_TERMS.items():
                if lower_word in terms:
                    keyword_clues.add(lower_word)
                    evidence.append(f"{category} clue '{lower_word}' found in {source}")

            if lower_word in self.BONUS_TERMS:
                keyword_clues.add(lower_word)
                evidence.append(f"bonus clue '{lower_word}' found in {source}")

        # Route strings
        for match in self.ROUTE_PATTERN.findall(text):
            if self._looks_like_candidate_route(match):
                route_clues.add(match)

        # Query parameter clues
        for _, key, value in self.QUERY_FLAG_PATTERN.findall(text):
            key_lower = key.lower()
            if self._looks_like_flag_name(key_lower):
                clue = f"{key_lower}={value}"
                query_clues.add(clue)
                evidence.append(f"query clue '{clue}' found in {source}")

        # Storage clues
        for storage_type, key in self.STORAGE_PATTERN.findall(text):
            storage_clues.add(key)
            evidence.append(f"{storage_type} clue '{key}' found in {source}")

        # Feature-flag / environment identifiers
        for match in self.FLAG_NAME_PATTERN.findall(text):
            lower_match = match.lower()
            flag_clues.add(lower_match)
            evidence.append(f"flag clue '{lower_match}' found in {source}")

        # Interaction patterns
        for interaction_type, patterns in self.INTERACTION_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in lower_text:
                    interaction_clues.add(interaction_type)
                    evidence.append(
                        f"{interaction_type} clue '{pattern}' found in {source}"
                    )

        # Navigation patterns
        for pattern in self.NAVIGATION_PATTERNS:
            if pattern.lower() in lower_text:
                navigation_clues.add("client_navigation")
                evidence.append(f"navigation clue '{pattern}' found in {source}")

        return {
            "route_clues": route_clues,
            "keyword_clues": keyword_clues,
            "interaction_clues": interaction_clues,
            "navigation_clues": navigation_clues,
            "flag_clues": flag_clues,
            "storage_clues": storage_clues,
            "query_clues": query_clues,
            "evidence": evidence,
        }

    def _looks_like_candidate_route(self, value: str) -> bool:
        if not value.startswith("/"):
            return False
        if value.startswith("//"):
            return False
        if len(value) <= 1:
            return False
        if any(
            value.endswith(ext)
            for ext in (
                ".js",
                ".css",
                ".png",
                ".jpg",
                ".jpeg",
                ".gif",
                ".svg",
                ".woff",
                ".woff2",
                ".ttf",
                ".map",
                ".ico",
                ".json",
                ".xml",
                ".txt",
            )
        ):
            return False
        return True

    def _looks_like_flag_name(self, value: str) -> bool:
        return value in {
            "debug",
            "preview",
            "beta",
            "alpha",
            "test",
            "staging",
            "sandbox",
            "feature",
            "flag",
            "flags",
            "experiment",
            "experiments",
            "rollout",
            "canary",
            "internal",
            "admin",
        }
