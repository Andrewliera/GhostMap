from dataclasses import dataclass
from typing import Optional, Set, List
import hashlib


@dataclass
class VerificationResult:
    url: str
    status: Optional[int]
    redirected_to: Optional[str]
    title: str
    body_hash: str
    is_distinct: bool
    evidence_score: int
    evidence: List[str]


class DiscoveryVerifier:
    def hash_body(self, html: str) -> str:
        return hashlib.sha256((html or "").encode("utf-8", errors="ignore")).hexdigest()

    def verify_page(
        self,
        candidate_url: str,
        status: Optional[int],
        final_url: Optional[str],
        title: str,
        html: str,
        baseline_hashes: Set[str],
        baseline_titles: Set[str],
    ) -> VerificationResult:
        evidence: List[str] = []
        score = 0

        body_hash = self.hash_body(html)
        is_404 = self.is_not_found(status, title, html)

        if is_404:
            evidence.append("page appears to be 404 / not found")
            is_distinct = False
        else:
            is_distinct = body_hash not in baseline_hashes

            if status == 200:
                score += 2
                evidence.append("candidate returned HTTP 200")

            if final_url and final_url != candidate_url:
                evidence.append(f"candidate redirected to {final_url}")

            if is_distinct:
                score += 3
                evidence.append("page content is distinct from known pages")

            if title and title not in baseline_titles:
                score += 2
                evidence.append(f"page title '{title}' is distinct")

        return VerificationResult(
            url=final_url or candidate_url,
            status=status,
            redirected_to=final_url
            if final_url and final_url != candidate_url
            else None,
            title=title,
            body_hash=body_hash,
            is_distinct=is_distinct,
            evidence_score=score,
            evidence=evidence,
        )

    def is_not_found(self, status, title, html):
        title = (title or "").lower()
        html = (html or "").lower()

        if status == 404:
            return True

        keywords = [
            "404",
            "Doesn't Exist",
            "not found",
            "page not found",
            "does not exist",
            "cannot be found",
        ]

        if any(k in title for k in keywords):
            return True

        if any(k in html for k in keywords):
            return True

        return False
