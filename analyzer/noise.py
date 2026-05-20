"""
Canonical third-party noise classification.

All scan-time filtering for marketing telemetry, RUM beacons, ad pixels,
and CDN-hosted vendor scripts should route through this module so the
scoring funnel is consistent across endpoint_priority, security,
idor_detector, and response modules.

Categories returned by classify():
  - "rum"            : real-user-monitoring beacons (Datadog, Sentry, NewRelic)
  - "marketing"      : ABM / lead-gen / chat / engagement (6sense, Marketo, Salesloft, Qualified, StackAdapt)
  - "analytics"      : page-view + event analytics (GA, GTM, Segment, Amplitude, Mixpanel, Hotjar, Adobe)
  - "ads"            : ad pixels and attribution (DoubleClick, Facebook, LinkedIn, TikTok, Reddit, Snap)
  - "cdn_vendor"     : CDN-hosted vendor scripts (recaptcha, AWS WAF, Wistia, Vimeo embed)
  - "static_asset"   : js/css/images/fonts/maps tiles
  - "framework"      : Next.js / React / Vite framework internals
  - None             : not noise; treat as in-scope candidate
"""

from urllib.parse import urlparse


# Domain or path fragments grouped by category. Order matters only for clarity.
_NOISE_RULES = {
    "rum": (
        "browser-intake-datadoghq.com",
        "datadoghq-browser-agent.com",
        "ingest.sentry.io",
        "sentry.io/api/",
        "o.sentry.io",
        "newrelic.com/insights",
        "bam.nr-data.net",
        "bam-cell.nr-data.net",
        "rum.appdynamics.com",
        "rs.fullstory.com",
        "fullstory.com/rec",
        "logrocket.io",
        "cdn.logrocket.io",
        "r.lr-ingest.io",
    ),
    "marketing": (
        # 6sense (ABM)
        "6sc.co",
        "6sense.com",
        "epsilon.6sense.com",
        # Marketo
        "munchkin.marketo.net",
        "marketo.com/munchkin",
        # Salesloft
        "scout.salesloft.com",
        "scout-cdn.salesloft.com",
        # StackAdapt
        "tags.srv.stackadapt.com",
        "srv.stackadapt.com",
        # Qualified (live chat / ABM)
        "js.qualified.com",
        "app.qualified.com",
        # Drift, Intercom, Zendesk widgets
        "js.driftt.com",
        "js.intercomcdn.com",
        "widget.intercom.io",
        "ekr.zdassets.com",
        "static.zdassets.com",
        # Adobe Audience Manager + Target
        "demdex.net",
        "omtrdc.net",
        "everesttech.net",
        "tt.omtrdc.net",
        # 6sense wrapper / jscloud (Adobe Launch host)
        "jscloud.net",
        # Bombora, Madison Logic, Demandbase
        "ml314.com",
        "bcp.crwdcntrl.net",
        "tags.bkrtx.com",
        "company-target.com",
    ),
    "analytics": (
        # Google
        "google-analytics.com",
        "analytics.google.com",
        "googletagmanager.com",
        "/gtag/js",
        "/gtag/destination",
        "/collect?v=",
        # Segment
        "cdn.segment.com",
        "api.segment.io",
        # Amplitude
        "amplitude.com",
        "cdn.amplitude.com",
        "sr-client-cfg.amplitude.com",
        "api2.amplitude.com",
        # Mixpanel
        "mixpanel.com",
        "api-js.mixpanel.com",
        # Hotjar / Heap / FullStory
        "hotjar.com",
        "static.hotjar.com",
        "heapanalytics.com",
        "cdn.heapanalytics.com",
        # Cloudflare Insights
        "cloudflareinsights.com",
        "static.cloudflareinsights.com",
        # Adobe Analytics
        "adobedtm.com",
        "assets.adobedtm.com",
        "sc.omtrdc.net",
    ),
    "ads": (
        "doubleclick.net",
        "googleads.g.doubleclick.net",
        "googleadservices.com",
        "google.com/pagead",
        "google.com/rmkt",
        "google.com/ccm/",
        "google.com/recaptcha",
        # Meta
        "connect.facebook.net",
        "facebook.com/tr",
        # LinkedIn ads
        "ads.linkedin.com",
        "px.ads.linkedin.com",
        "snap.licdn.com",
        "li.lms-analytics",
        # TikTok
        "analytics.tiktok.com",
        "tiktok.com/api",
        # Reddit
        "redditstatic.com/ads",
        "pixel-config.reddit.com",
        "redditmedia.com/ads",
        # Snap
        "sc-static.net/scevent",
        # Bing / Microsoft
        "bat.bing.com",
        "clarity.ms",
        # AppNexus / TradeDesk / general DSPs
        "secure.adnxs.com",
        "adsrvr.org",
        "casalemedia.com",
    ),
    "cdn_vendor": (
        "recaptcha",
        "gstatic.com/recaptcha",
        "awswaf.com",
        "edge.sdk.awswaf.com",
        "fast.wistia.net",
        "fast.wistia.com",
        "player.vimeo.com/api",
        "youtube.com/youtubei",
        "yt3.ggpht.com",
        "maps.googleapis.com",
        "googleapis.com/maps",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "unpkg.com",
    ),
    "framework": (
        "/_next/",
        "/_next/static/",
        "/__next/",
        "/_nuxt/",
        "/_vite/",
        "/_astro/",
        "/_rsc=",
        "_rsc=",
    ),
}

_STATIC_EXTENSIONS = (
    ".css", ".js", ".mjs", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mov", ".m3u8", ".ts",
    ".pdf", ".txt",
)


def _path_only(url: str) -> str:
    """Lowercased URL minus the query string, for extension matching."""
    return (url or "").lower().split("?", 1)[0]


def is_static_asset(url: str) -> bool:
    """True if URL is a static file by extension or known static path."""
    if not url:
        return False
    path = _path_only(url)
    if any(path.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return True
    return any(p in path for p in ("/static/", "/assets/", "/fonts/"))


def classify(url: str):
    """
    Classify a URL into a noise category, or return None if it's a real
    in-scope candidate. Caller decides what to do per category — most
    callers will just want `is_third_party_noise(url)` below.
    """
    if not url:
        return None
    lower = url.lower()
    for category, patterns in _NOISE_RULES.items():
        if any(p in lower for p in patterns):
            return category
    if is_static_asset(url):
        return "static_asset"
    return None


def is_third_party_noise(url: str) -> bool:
    """
    True if URL should be filtered out of attack-surface scoring entirely.
    This is the canonical predicate; all five legacy filter methods in
    the codebase delegate here.
    """
    return classify(url) is not None


def is_first_party(url: str, scope_host: str) -> bool:
    """
    True if URL's hostname is the scope host or a subdomain of it.
    Use to keep responses *to* in-scope assets even when query params
    look noisy (e.g., a real auth flow that includes a CSRF token).
    """
    if not url or not scope_host:
        return False
    try:
        host = urlparse(url).netloc.lower()
    except (ValueError, TypeError):
        return False
    scope_host = scope_host.lower().lstrip(".")
    if host == scope_host:
        return True
    return host.endswith("." + scope_host)
