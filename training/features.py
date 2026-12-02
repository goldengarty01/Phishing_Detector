"""Domain-level feature extraction. MUST stay in sync with extension/features.js."""
import math
import re

# Free-hosting / site-builder suffixes treated like public suffixes, so that
# "evil-login.web.app" is judged on "evil-login" rather than on "web.app".
PLATFORM_SUFFIXES = [
    "web.app", "firebaseapp.com", "repl.co", "weeblysite.com", "workers.dev",
    "square.site", "dweb.link", "pantheonsite.io", "godaddysites.com",
    "duckdns.org", "ipfs.io", "infura-ipfs.io", "cloudflare-ipfs.com",
    "netlify.app", "vercel.app", "pages.dev", "github.io", "glitch.me",
    "herokuapp.com", "blogspot.com", "wixsite.com", "weebly.com",
    "000webhostapp.com", "myfreesites.net", "webflow.io", "azurewebsites.net",
    "appspot.com", "onrender.com", "r2.dev", "xsph.ru", "ukit.me", "wasmer.app",
    "framer.app", "carrd.co", "typedream.app", "my.canva.site", "surge.sh",
]
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "nic", "mil"}
KEYWORDS = [
    "login", "signin", "secure", "verify", "account", "update", "confirm",
    "support", "wallet", "bank", "pay", "webmail", "auth", "service",
    "online", "portal", "billing", "recover", "unlock", "suspend",
]
VOWELS = set("aeiou")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "sld_len", "reg_len", "sld_digits", "sld_digit_ratio", "sld_hyphens",
    "sld_other_chars", "sld_entropy", "sld_max_consonant_run", "sld_vowel_ratio",
    "sld_letter_digit_switches", "suffix_len", "suffix_labels", "tld_prob",
    "is_ip", "kw_in_sld", "has_punycode",
]


def get_host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        host = ""
    host = host.lower().rstrip(".")
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host


def split_host(host: str):
    """Return (sld, suffix, is_ip). 'www.' is ignored."""
    if host.startswith("www."):
        host = host[4:]
    if IPV4.match(host) or ":" in host:
        return host, "", True
    for p in PLATFORM_SUFFIXES:
        if host.endswith("." + p):
            rest = host[: -(len(p) + 1)]
            return rest.split(".")[-1], p, False
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return labels[-3], labels[-2] + "." + labels[-1], False
    if len(labels) >= 2:
        return labels[-2], labels[-1], False
    return labels[0], "", False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def max_consonant_run(s: str) -> int:
    best = cur = 0
    for c in s:
        if "a" <= c <= "z" and c not in VOWELS:
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


def registered_domain(url: str) -> str:
    sld, suffix, is_ip = split_host(get_host(url))
    return sld if is_ip else (sld + "." + suffix if suffix else sld)


def extract(url: str, tld_map: dict, prior: float):
    host = get_host(url)
    sld, suffix, is_ip = split_host(host)
    n = len(sld)
    digits = sum(1 for c in sld if "0" <= c <= "9")
    hyphens = sld.count("-")
    other = sum(1 for c in sld if not (("a" <= c <= "z") or ("0" <= c <= "9") or c == "-"))
    vowels = sum(1 for c in sld if c in VOWELS)
    switches = 0
    for a, b in zip(sld, sld[1:]):
        if (("a" <= a <= "z") and ("0" <= b <= "9")) or (("0" <= a <= "9") and ("a" <= b <= "z")):
            switches += 1
    return [
        n,
        n + (len(suffix) + 1 if suffix else 0),
        digits,
        digits / n if n else 0.0,
        hyphens,
        other,
        entropy(sld),
        max_consonant_run(sld),
        vowels / n if n else 0.0,
        switches,
        len(suffix),
        (suffix.count(".") + 1) if suffix else 0,
        tld_map.get(suffix, prior),
        1 if is_ip else 0,
        sum(1 for k in KEYWORDS if k in sld),
        1 if "xn--" in host else 0,
    ]
