from typing import Any, Dict, List, Set
from urllib.parse import urljoin


class CandidateGenerator:
    COMMON_DISCOVERY_PATHS = [
        "/hidden",
        "/secret",
        "/debug",
        "/admin",
        "/internal",
        "/preview",
        "/beta",
        "/alpha",
        "/staging",
        "/sandbox",
        "/console",
        "/dashboard",
        "/portal",
        "/tools",
        "/labs",
        "/experiments",
        "/status",
        "/health",
    ]

    def generate(self, base_url: str, clues: Dict[str, Any]) -> List[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []
        seen: Set[str] = set()

        def add_candidate(path: str, source: str, confidence: str) -> None:
            if not path.startswith("/"):
                path = "/" + path
            absolute = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            if absolute in seen:
                return
            seen.add(absolute)
            candidates.append(
                {
                    "path": path,
                    "url": absolute,
                    "source": source,
                    "confidence": confidence,
                }
            )

        for route in clues.get("route_clues", []):
            add_candidate(route, "route_clue", "HIGH")

        for keyword in clues.get("keyword_clues", []):
            add_candidate("/{}".format(keyword), "keyword_clue", "MEDIUM")

        for flag in clues.get("flag_clues", []):
            add_candidate("/{}".format(flag), "flag_clue", "MEDIUM")

        for path in self.COMMON_DISCOVERY_PATHS:
            add_candidate(path, "common_discovery_path", "LOW")

        return candidates

