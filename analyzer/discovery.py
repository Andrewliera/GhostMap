from typing import Any, List, Dict

from discovery.clue_miner import ClueMiner
from discovery.candidate_generator import CandidateGenerator
from discovery.route_probe import RouteProbe
from discovery.interaction_runner import InteractionRunner
from discovery.script_miner import ScriptMiner
from core.scope import Scope


class DiscoveryAnalyzer:
    def __init__(self, scope=None) -> None:
        self.clue_miner = ClueMiner()
        self.candidate_generator = CandidateGenerator()
        self.route_probe = RouteProbe()
        self.interaction_runner = InteractionRunner()
        self.script_miner = ScriptMiner()
        self.scope = scope or Scope.permissive()

    def run(self, base_url: str, pages: List[Dict[str, Any]]) -> Dict[str, Any]:
        clues = self.clue_miner.mine(pages)
        script_clues = self.script_miner.mine_scripts(pages)
        clues = self.merge_clues(clues, script_clues)
        if not pages:
            return {
                "clues": clues,
                "candidates": [],
                "interactions": [],
                "discoveries": [],
            }
        candidates = self.candidate_generator.generate(base_url, clues)

        # Gate hidden-route probing: program must permit it AND the
        # generated candidate must pass the in-scope check.
        if self.scope.permits("hidden_route_probing"):
            in_scope_candidates = [
                c for c in candidates
                if self.scope.is_in_scope(
                    c.get("resolved_url") or c.get("url") or ""
                )
            ]
            probed_candidates = self.route_probe.probe_candidates_parallel(
                candidates=in_scope_candidates,
                baseline_pages=pages,
                timeout_ms=2500,
                max_candidates=10,
                max_concurrent=3,
            )
        else:
            probed_candidates = []

        interactions = self.interaction_runner.run(
            base_url, clues.get("interaction_clues", [])
        )
        known_urls = {self.normalize_url(page.get("url", "")) for page in pages}
        discoveries = self._build_discoveries(
            clues=clues,
            probed_candidates=probed_candidates,
            interactions=interactions,
            known_urls=known_urls,
        )

        return {
            "clues": clues,
            "candidates": probed_candidates,
            "interactions": interactions,
            "discoveries": discoveries,
        }

    def _build_discoveries(
        self,
        clues: Dict[str, Any],
        probed_candidates: List[Dict[str, Any]],
        interactions: List[Dict[str, Any]],
        known_urls,
    ) -> List[Dict[str, Any]]:
        discoveries: List[Dict[str, Any]] = []

        for candidate in probed_candidates:
            candidate_url = self.normalize_url(
                candidate.get("resolved_url") or candidate.get("url") or ""
            )

            # skip framework/internal routes
            if self.is_framework_noise(candidate_url):
                continue
            if candidate_url in known_urls:
                continue
            score = candidate.get("evidence_score", 0)
            evidence = list(candidate.get("evidence", []))

            if candidate.get("source") == "route_clue":
                score += 2
                evidence.append("candidate originated from route clue")

            if any(
                keyword in candidate.get("url", "").lower()
                for keyword in clues.get("keyword_clues", [])
            ):
                score += 2
                evidence.append("candidate matches keyword clue")

            if candidate.get("is_distinct"):
                confidence = self._classify_score(score)
                discoveries.append(
                    {
                        "type": "hidden_route_candidate",
                        "url": candidate_url,
                        "confidence": confidence,
                        "evidence_score": score,
                        "evidence": evidence,
                    }
                )

        for interaction in interactions:
            score = interaction.get("evidence_score", 0)
            evidence = list(interaction.get("evidence", []))

            if "konami_code" in clues.get("interaction_clues", []):
                score += 2
                evidence.append("konami clue found in source")

            discoveries.append(
                {
                    "type": "interaction_discovery",
                    "url": interaction.get("resolved_url"),
                    "confidence": self._classify_score(score),
                    "evidence_score": score,
                    "evidence": evidence,
                }
            )

        discoveries.sort(key=lambda x: x.get("evidence_score", 0), reverse=True)
        return discoveries

    def _classify_score(self, score: int) -> str:
        if score >= 11:
            return "CONFIRMED"
        if score >= 7:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        return "LOW"

    def normalize_url(self, url: str) -> str:
        return (url or "").split("#")[0].rstrip("/")

    def merge_clues(
        self, base: Dict[str, Any], extra: Dict[str, Any]
    ) -> Dict[str, Any]:
        merged = dict(base)

        list_keys = [
            "route_clues",
            "keyword_clues",
            "interaction_clues",
            "navigation_clues",
            "flag_clues",
            "storage_clues",
            "query_clues",
            "evidence",
        ]

        for key in list_keys:
            merged[key] = sorted(set(base.get(key, []) + extra.get(key, [])))

        merged["script_urls"] = extra.get("script_urls", [])
        merged["script_evidence"] = extra.get("script_evidence", [])

        return merged

    def is_framework_noise(self, url: str) -> bool:
        url = (url or "").lower()

        noise_patterns = [
            "/_next",
            "/static",
            "/webpack",
            "/chunks",
            "/polyfills",
            "/build",
            "/assets",
        ]

        return any(p in url for p in noise_patterns)
