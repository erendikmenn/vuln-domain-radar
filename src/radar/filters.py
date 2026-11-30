"""Cheap keyword pre-filter.

Millions of domains arrive per day; only a handful look like a branded
vulnerability disclosure. This module scores each name with fast regex rules so
that only a few hundred candidates per day reach the (expensive) LLM step.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Hosting platforms where the interesting part is the subdomain, not the domain.
HOSTING_SUFFIXES = (
    "github.io",
    "gitlab.io",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
)

MULTI_PART_TLDS = ("co.uk", "com.tr", "com.au", "co.jp", "com.br", "org.uk", "net.tr")

# Building blocks of the branded-vulnerability patterns. PREFILTER below is
# derived from the same tuples, so the two can never drift apart.
X2_TARGETS = ("shell", "root", "own", "pwn", "rce")
X_SUFFIXES = (
    "bleed", "hammer", "jacking", "smash", "spill", "shock",
    "poison", "break", "escape", "leak", "doom", "storm",
)
CVE_PREFIX = r"cve-?(?:19|20)[0-9]{2}"

# "citrixbleed2": an optional digit for sequels.
X_SUFFIX_RE = re.compile(r"^(?P<product>[a-z0-9]{3,})-?(?:" + "|".join(X_SUFFIXES) + r")\d?$")

X2_RE = re.compile(
    r"^(?P<product>[a-z0-9]{2,})-?(?P<conn>2|4|to)-?(?P<target>" + "|".join(X2_TARGETS) + r")$"
)

# Strong signals: classic branded-vulnerability naming patterns.
STRONG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # 2/to/4: "react2shell", "nginx-to-root", "log4shell", "spring4shell"
    ("x2shell", X2_RE),
    ("x-suffix", X_SUFFIX_RE),
    ("cve-id", re.compile(r"cve-?(?P<year>(?:19|20)\d{2})-?(?P<num>\d{4,7})")),
]

# Weak signals: suspicious tokens anywhere in the name.
WEAK_TOKENS = ("rce", "pwn", "exploit", "vuln", "zeroday", "0day", "poc", "shell", "root", "bleed")

# Necessary condition for is_candidate(), cheap enough to run on every name
# from the CT firehose (millions per hour). A name can only reach
# REPORT_THRESHOLD through a strong pattern (each contains one of these
# substrings) or through two weak tokens (each is listed here). Matching is
# case-insensitive and unanchored, so it may only over-match, never miss.
_PREFILTER_SRC = "|".join(
    [CVE_PREFIX, *X_SUFFIXES, r"(?:2|4|to)-?own", *(re.escape(t) for t in WEAK_TOKENS)]
)
PREFILTER = re.compile(_PREFILTER_SRC, re.I)
PREFILTER_BYTES = re.compile(_PREFILTER_SRC.encode(), re.I)

# Common words that contain weak tokens but are almost never disclosure sites.
BENIGN_WORDS = (
    "shellfish",
    "eggshell",
    "nutshell",
    "seashell",
    "shelley",
    "shelly",
    "rootbeer",
    "grassroots",
    "roots",
    "rooter",
    "taproot",
    "rootcanal",
    "bleeding",
)

STRONG_SCORE = 0.8
WEAK_SCORE = 0.25
REPORT_THRESHOLD = 0.5


@dataclass
class Candidate:
    domain: str
    label: str
    score: float
    reasons: list[str] = field(default_factory=list)
    product_hint: str | None = None


def normalize(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    return domain


def brand_label(domain: str) -> str:
    """Return the part of the name a researcher would have chosen.

    ``foo2shell.com`` -> ``foo2shell``; ``www.foo2shell.co.uk`` -> ``foo2shell``;
    ``foo2shell.github.io`` -> ``foo2shell``.
    """
    domain = normalize(domain)
    for suffix in HOSTING_SUFFIXES + MULTI_PART_TLDS:
        if domain.endswith("." + suffix):
            rest = domain[: -len(suffix) - 1]
            return rest.split(".")[-1]
    parts = domain.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0]


def score(domain: str) -> Candidate:
    domain = normalize(domain)
    label = brand_label(domain)
    cand = Candidate(domain=domain, label=label, score=0.0)

    for name, pattern in STRONG_PATTERNS:
        m = pattern.search(label)
        if m:
            cand.score = max(cand.score, STRONG_SCORE)
            cand.reasons.append(f"pattern:{name}")
            product = m.groupdict().get("product")
            if product and not cand.product_hint:
                cand.product_hint = product

    # "proxyshell": a known product directly followed by "shell".
    if label.endswith("shell") and not cand.reasons:
        from radar.ct_vocab import CT_PRODUCT_VOCAB_SET

        product = label[: -len("shell")].rstrip("-")
        if product in CT_PRODUCT_VOCAB_SET:
            cand.score = STRONG_SCORE
            cand.reasons.append("pattern:product-shell")
            cand.product_hint = product

    if any(word in label for word in BENIGN_WORDS):
        if cand.score < STRONG_SCORE:
            cand.reasons.append("benign-word")
            cand.score = 0.0
            return cand

    weak_hits = [tok for tok in WEAK_TOKENS if tok in label]
    if weak_hits:
        cand.reasons.extend(f"token:{t}" for t in weak_hits)
        cand.score = min(1.0, max(cand.score, WEAK_SCORE * len(weak_hits)))

    return cand


def is_candidate(domain: str, threshold: float = REPORT_THRESHOLD) -> Candidate | None:
    cand = score(domain)
    return cand if cand.score >= threshold else None


def _product_known(product: str) -> bool:
    from radar.ct_vocab import CT_PRODUCT_VOCAB_SET

    return product in CT_PRODUCT_VOCAB_SET or product.rstrip("0123456789") in CT_PRODUCT_VOCAB_SET


def is_candidate_ct(domain: str, threshold: float = REPORT_THRESHOLD) -> Candidate | None:
    """Stricter gate for names from CT logs (millions per hour).

    x2shell and cve-id matches pass as usual. An x-suffix match alone only
    counts when its product part is a known product or technology, unless
    the name also carries two weak tokens; the same holds for x2shell names
    using the 'to' connector or the 'own' target. Always a subset of
    is_candidate().
    """
    from radar.ct_vocab import CT_BENIGN_LABELS

    cand = is_candidate(domain, threshold)
    if cand is None or cand.label in CT_BENIGN_LABELS:
        return None
    strong = [r for r in cand.reasons if r.startswith("pattern:")]
    weak = sum(r.startswith("token:") for r in cand.reasons)
    product = None
    if strong == ["pattern:x-suffix"]:
        product = X_SUFFIX_RE.search(cand.label).group("product")
    elif strong == ["pattern:x2shell"]:
        # "renting-to-own", "alberto-root": only "<x>2<target>" stays open;
        # the 'to' connector and the 'own' target need a known product.
        m = X2_RE.search(cand.label)
        if m.group("conn") == "to" or m.group("target") == "own":
            product = m.group("product")
    if product is not None and not _product_known(product) and weak < 2:
        return None
    return cand
