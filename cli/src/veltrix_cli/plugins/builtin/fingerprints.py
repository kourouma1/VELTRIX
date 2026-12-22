"""Signatures of web technologies, read from one HTTP response.

Each rule names a technology and the signal that suggests it. A signal is a clue, not a proof:
servers can hide or fake their headers and any page can contain any string. That is why every
detection keeps the signal that produced it and a confidence level with its reason.

All patterns are simple (no nested repetition) and run on a bounded part of the page.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    pattern: re.Pattern[str]  # a `version` group, when present, gives the version


def _rule(name: str, category: str, pattern: str) -> Rule:
    return Rule(name, category, re.compile(pattern, re.IGNORECASE))


VERSION = r"(?P<version>\d{1,4}(?:\.\d{1,4}){0,3})"

# header name -> rules on its value
HEADER_RULES: dict[str, tuple[Rule, ...]] = {
    "server": (
        _rule("nginx", "web server", rf"^nginx(?:/{VERSION})?"),
        _rule("Apache HTTP Server", "web server", rf"^apache(?:/{VERSION})?"),
        _rule("Microsoft IIS", "web server", rf"^microsoft-iis(?:/{VERSION})?"),
        _rule("LiteSpeed", "web server", r"^litespeed"),
        _rule("OpenResty", "web server", rf"^openresty(?:/{VERSION})?"),
        _rule("Caddy", "web server", r"^caddy"),
        _rule("Envoy", "proxy", r"^envoy"),
        _rule("Cloudflare", "cdn", r"^cloudflare"),
        _rule("Akamai", "cdn", r"^akamaighost"),
        _rule("Google Web Server", "web server", r"^gws"),
        _rule("GitHub Pages", "hosting", r"^github\.com"),
        _rule("Vercel", "hosting", r"^vercel"),
        _rule("Netlify", "hosting", r"^netlify"),
        _rule("Amazon S3", "hosting", r"^amazons3"),
    ),
    "x-powered-by": (
        _rule("PHP", "language", rf"php(?:/{VERSION})?"),
        _rule("ASP.NET", "framework", r"asp\.net"),
        _rule("Express", "framework", r"^express"),
        _rule("Next.js", "framework", rf"next\.js(?: {VERSION})?"),
        _rule("Nuxt", "framework", r"nuxt"),
        _rule("WP Engine", "hosting", r"wp engine"),
    ),
    "x-aspnet-version": (_rule("ASP.NET", "framework", rf"^{VERSION}"),),
    "x-generator": (_rule("Drupal", "cms", rf"^drupal(?: {VERSION})?"),),
    "x-drupal-cache": (_rule("Drupal", "cms", r"."),),
    "cf-ray": (_rule("Cloudflare", "cdn", r"."),),
    "x-vercel-id": (_rule("Vercel", "hosting", r"."),),
    "x-nf-request-id": (_rule("Netlify", "hosting", r"."),),
    "x-github-request-id": (_rule("GitHub Pages", "hosting", r"."),),
    "x-amz-cf-id": (_rule("Amazon CloudFront", "cdn", r"."),),
    "via": (
        _rule("Varnish", "cache", r"varnish"),
        _rule("Amazon CloudFront", "cdn", r"cloudfront"),
    ),
    "x-varnish": (_rule("Varnish", "cache", r"."),),
    "x-served-by": (_rule("Fastly", "cdn", r"cache-"),),
    "x-shopid": (_rule("Shopify", "e-commerce", r"."),),
    "x-wix-request-id": (_rule("Wix", "website builder", r"."),),
    "x-litespeed-cache": (_rule("LiteSpeed Cache", "cache", r"."),),
}

# rules on cookie names (values are never read)
COOKIE_RULES: tuple[Rule, ...] = (
    _rule("PHP", "language", r"^PHPSESSID$"),
    _rule("ASP.NET", "framework", r"^(?:ASP\.NET_SessionId|\.AspNetCore\.)"),
    _rule("Java servlet container", "language", r"^JSESSIONID$"),
    _rule("Laravel", "framework", r"^laravel_session$"),
    _rule("CodeIgniter", "framework", r"^ci_session$"),
    _rule("WordPress", "cms", r"^(?:wordpress_|wp-settings-)"),
    _rule("Shopify", "e-commerce", r"^_shopify_"),
    _rule("Cloudflare", "cdn", r"^(?:__cf_bm|cf_clearance)$"),
    _rule("AWS Elastic Load Balancing", "load balancer", r"^AWSALB"),
)

# rules on the page source
HTML_RULES: tuple[Rule, ...] = (
    _rule("WordPress", "cms", r"/wp-(?:content|includes)/"),
    _rule("Drupal", "cms", r"Drupal\.settings|/sites/default/files/"),
    _rule("Joomla", "cms", r"/media/jui/"),
    _rule("Shopify", "e-commerce", r"cdn\.shopify\.com"),
    _rule("Wix", "website builder", r"static\.wixstatic\.com"),
    _rule("Squarespace", "website builder", r"static1\.squarespace\.com"),
    _rule("Next.js", "framework", r"__NEXT_DATA__|/_next/static/"),
    _rule("Nuxt", "framework", r"__NUXT__|/_nuxt/"),
    _rule("Angular", "framework", rf'ng-version="{VERSION}"'),
    _rule("jQuery", "javascript library", rf"jquery(?:-{VERSION})?(?:\.min)?\.js"),
    _rule("Bootstrap", "ui framework", r"bootstrap(?:\.min)?\.(?:css|js)"),
    _rule("Google Tag Manager", "tag manager", r"googletagmanager\.com/(?:gtm\.js|gtag/js)"),
    _rule("Google Analytics", "analytics", r"google-analytics\.com/(?:analytics|ga)\.js"),
    _rule("Matomo", "analytics", r"(?:matomo|piwik)\.js"),
    _rule("Plausible", "analytics", r"plausible\.io/js"),
    _rule("HubSpot", "marketing", r"js\.hs-scripts\.com|js\.hs-analytics\.net"),
    _rule("Meta Pixel", "analytics", r"connect\.facebook\.net/[^\"'\s]{1,40}/fbevents\.js"),
    _rule("reCAPTCHA", "security", r"google\.com/recaptcha/|recaptcha/api\.js"),
    _rule("hCaptcha", "security", r"hcaptcha\.com/1/api\.js"),
    _rule("jsDelivr", "cdn", r"cdn\.jsdelivr\.net"),
    _rule("cdnjs", "cdn", r"cdnjs\.cloudflare\.com"),
)

GENERATOR = (
    re.compile(r"""<meta\s[^>]{0,300}?name=["']generator["'][^>]{0,300}?content=["']([^"'<>]{1,120})["']""", re.I),
    re.compile(r"""<meta\s[^>]{0,300}?content=["']([^"'<>]{1,120})["'][^>]{0,300}?name=["']generator["']""", re.I),
)
TITLE = re.compile(r"<title[^>]{0,200}>([^<]{1,300})</title>", re.IGNORECASE)

# Response headers that protect visitors; their absence on this response is observed too.
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
)
