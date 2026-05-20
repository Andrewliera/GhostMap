from typing import Any, List, Dict
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError


class InteractionRunner:
    KONAMI_SEQUENCE = [
        "ArrowUp",
        "ArrowUp",
        "ArrowDown",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "ArrowLeft",
        "ArrowRight",
        "b",
        "a",
    ]

    def run(
        self,
        base_url: str,
        interaction_clues: List[str],
        timeout_ms: int = 5000,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []

        if (
            "konami_code" not in interaction_clues
            and "keyboard_listener" not in interaction_clues
        ):
            return results

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()

            try:
                page.goto(base_url, timeout=timeout_ms)
                page.wait_for_timeout(750)

                before_url = page.url
                before_title = page.title()
                before_html = page.content()

                for key in self.KONAMI_SEQUENCE:
                    page.keyboard.press(key)

                page.wait_for_timeout(1000)

                after_url = page.url
                after_title = page.title()
                after_html = page.content()

                changed = (
                    after_url != before_url
                    or after_title != before_title
                    or after_html != before_html
                )

                if changed:
                    evidence = []
                    score = 0

                    if after_url != before_url:
                        evidence.append("Konami code triggered URL change")
                        score += 4
                    if after_title != before_title:
                        evidence.append("Konami code changed page title")
                        score += 2
                    if after_html != before_html:
                        evidence.append("Konami code changed DOM/content")
                        score += 3

                    results.append(
                        {
                            "type": "konami_interaction",
                            "start_url": before_url,
                            "resolved_url": after_url,
                            "page_title": after_title,
                            "evidence_score": score,
                            "evidence": evidence,
                        }
                    )
            except PlaywrightTimeoutError:
                pass
            except Exception:
                pass
            finally:
                browser.close()

        return results
