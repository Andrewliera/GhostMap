from typing import Optional, Set, List, Dict, Any
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
from .verifier import DiscoveryVerifier


class RouteProbe:
    def __init__(self, verifier: Optional[DiscoveryVerifier] = None) -> None:
        self.verifier = verifier or DiscoveryVerifier()

    def probe_candidates(
        self,
        candidates: List[Dict[str, Any]],
        baseline_pages: List[Dict[str, Any]],
        timeout_ms: int = 2500,
        max_candidates: int = 10,
    ) -> List[Dict[str, Any]]:
        candidates = candidates[:max_candidates]

        baseline_hashes: Set[str] = {
            self.verifier.hash_body(page.get("html", "") or "")
            for page in baseline_pages
            if page.get("html")
        }

        baseline_titles: Set[str] = {
            (page.get("title", "") or "").strip()
            for page in baseline_pages
            if page.get("title")
        }

        results: List[Dict[str, Any]] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            for candidate in candidates:
                candidate_url = candidate.get("url", "")

                if not candidate_url:
                    continue

                if self.should_skip_candidate(candidate_url):
                    continue

                status: Optional[int] = None
                final_url: Optional[str] = None
                title = ""
                html = ""

                try:
                    response = page.goto(
                        candidate_url,
                        timeout=timeout_ms,
                        wait_until="commit",
                    )

                    if response:
                        status = response.status

                    try:
                        page.wait_for_timeout(250)
                        final_url = page.url
                        title = page.title()
                        html = page.content()
                    except Exception:
                        final_url = page.url

                except PlaywrightTimeoutError:
                    pass
                except Exception:
                    pass

                verification = self.verifier.verify_page(
                    candidate_url=candidate_url,
                    status=status,
                    final_url=final_url,
                    title=title,
                    html=html,
                    baseline_hashes=baseline_hashes,
                    baseline_titles=baseline_titles,
                )

                results.append(
                    {
                        **candidate,
                        "status": verification.status,
                        "resolved_url": verification.url,
                        "redirected_to": verification.redirected_to,
                        "page_title": verification.title,
                        "is_distinct": verification.is_distinct,
                        "evidence_score": verification.evidence_score,
                        "evidence": verification.evidence,
                    }
                )

            try:
                browser.close()
            except Exception:
                pass

        return results

    def probe_candidates_parallel(
        self,
        candidates: List[Dict[str, Any]],
        baseline_pages: List[Dict[str, Any]],
        timeout_ms: int = 2500,
        max_candidates: int = 10,
        max_concurrent: int = 3,  # Probe 3 URLs at once
    ) -> List[Dict[str, Any]]:
        """
        Probe candidates in parallel for 3-10x speedup.

        Uses async Playwright to test multiple URLs concurrently.
        Falls back to sync version if async fails.

        Args:
            candidates: List of route candidates to probe
            baseline_pages: Known pages for comparison
            timeout_ms: Page load timeout
            max_candidates: Max routes to probe
            max_concurrent: How many to test at once (3 recommended)

        Returns:
            List of verified candidates with status and evidence
        """
        try:
            import asyncio
            from playwright.async_api import (
                async_playwright,
                TimeoutError as AsyncTimeoutError,
            )

            # Extract baseline data
            baseline_hashes: Set[str] = {
                self.verifier.hash_body(page.get("html", "") or "")
                for page in baseline_pages
                if page.get("html")
            }

            baseline_titles: Set[str] = {
                (page.get("title", "") or "").strip()
                for page in baseline_pages
                if page.get("title")
            }

            async def probe_one(
                page, candidate: Dict[str, Any]
            ) -> Optional[Dict[str, Any]]:
                """Probe a single candidate URL."""
                candidate_url = candidate.get("url", "")

                if not candidate_url or self.should_skip_candidate(candidate_url):
                    return None

                status: Optional[int] = None
                final_url: Optional[str] = None
                title = ""
                html = ""

                try:
                    response = await page.goto(
                        candidate_url,
                        timeout=timeout_ms,
                        wait_until="commit",
                    )

                    if response:
                        status = response.status

                    try:
                        await page.wait_for_timeout(250)
                        final_url = page.url
                        title = await page.title()
                        html = await page.content()
                    except Exception:
                        final_url = page.url

                except AsyncTimeoutError:
                    pass
                except Exception:
                    pass

                # Verify page
                verification = self.verifier.verify_page(
                    candidate_url=candidate_url,
                    status=status,
                    final_url=final_url,
                    title=title,
                    html=html,
                    baseline_hashes=baseline_hashes,
                    baseline_titles=baseline_titles,
                )

                return {
                    **candidate,
                    "status": verification.status,
                    "resolved_url": verification.url,
                    "redirected_to": verification.redirected_to,
                    "page_title": verification.title,
                    "is_distinct": verification.is_distinct,
                    "evidence_score": verification.evidence_score,
                    "evidence": verification.evidence,
                }

            async def probe_all():
                """Probe all candidates with concurrency limit."""
                async with async_playwright() as p:
                    browser = await p.chromium.launch(headless=True)
                    context = await browser.new_context()

                    # Semaphore limits concurrent operations
                    sem = asyncio.Semaphore(max_concurrent)

                    async def bounded_probe(candidate):
                        """Probe with concurrency limit."""
                        async with sem:
                            page = await context.new_page()
                            try:
                                result = await probe_one(page, candidate)
                                return result
                            finally:
                                await page.close()

                    # Probe all candidates concurrently (with limit)
                    results = await asyncio.gather(
                        *[bounded_probe(c) for c in candidates[:max_candidates]]
                    )

                    await browser.close()

                    # Filter out None results
                    return [r for r in results if r is not None]

            # Run async function
            return asyncio.run(probe_all())

        except Exception as e:
            # Fallback to sync version on any error
            print(f"[!] Parallel probing failed ({e}), using sync version")
            return self.probe_candidates(
                candidates=candidates,
                baseline_pages=baseline_pages,
                timeout_ms=timeout_ms,
                max_candidates=max_candidates,
            )

    def should_skip_candidate(self, url: str) -> bool:
        lower = (url or "").lower()
        path = lower.split("?")[0]

        skip_patterns = [
            "/_next",
            "/static/",
            "/assets/",
            "/fonts/",
            "/cdn-cgi/",
        ]

        static_extensions = (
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
            ".ico",
            ".map",
        )

        return any(pattern in lower for pattern in skip_patterns) or path.endswith(
            static_extensions
        )
