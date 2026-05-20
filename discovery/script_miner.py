from typing import Any, Dict, List, Set
import requests

from discovery.clue_miner import ClueMiner


class ScriptMiner:
    def __init__(self) -> None:
        self.clue_miner = ClueMiner()

    def mine_scripts(
        self,
        pages: List[Dict[str, Any]],
        max_scripts: int = 20,
        timeout: int = 8,
    ) -> Dict[str, Any]:
        script_urls = self.collect_script_urls(pages)
        script_urls = script_urls[:max_scripts]

        script_pages: List[Dict[str, Any]] = []
        evidence: List[str] = []

        for script_url in script_urls:
            try:
                response = requests.get(
                    script_url,
                    timeout=timeout,
                    headers={
                        "User-Agent": "GhostMap/0.1",
                    },
                )

                content_type = response.headers.get("content-type", "")

                if response.status_code != 200:
                    continue

                if "javascript" not in content_type and ".js" not in script_url:
                    continue

                text = response.text

                script_pages.append(
                    {
                        "url": script_url,
                        "html": text,
                        "title": "",
                    }
                )

                evidence.append("script fetched and scanned: {}".format(script_url))

            except Exception:
                continue

        mined = self.clue_miner.mine(script_pages)

        mined["script_urls"] = script_urls
        mined["script_evidence"] = evidence

        return mined

    def collect_script_urls(self, pages: List[Dict[str, Any]]) -> List[str]:
        seen: Set[str] = set()
        scripts: List[str] = []

        for page in pages:
            for script_url in page.get("scripts", []):
                if not script_url:
                    continue

                if script_url in seen:
                    continue

                seen.add(script_url)
                scripts.append(script_url)

        return scripts
