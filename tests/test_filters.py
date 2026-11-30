import pytest

from radar.filters import brand_label, is_candidate, score


@pytest.mark.parametrize(
    ("domain", "label"),
    [
        ("foo2shell.com", "foo2shell"),
        ("www.foo2shell.com", "foo2shell"),
        ("*.foo2shell.com", "foo2shell"),
        ("foo2shell.co.uk", "foo2shell"),
        ("foo2shell.github.io", "foo2shell"),
        ("FOO2SHELL.COM.", "foo2shell"),
    ],
)
def test_brand_label(domain, label):
    assert brand_label(domain) == label


@pytest.mark.parametrize(
    ("domain", "product"),
    [
        ("react2shell.com", "react"),
        ("nginx-to-root.io", "nginx"),
        ("redisbleed.com", "redis"),
        ("kubejacking.dev", "kube"),
    ],
)
def test_strong_patterns_flag_branded_names(domain, product):
    cand = is_candidate(domain)
    assert cand is not None
    assert cand.product_hint == product


def test_cve_id_in_name_is_strong():
    cand = is_candidate("cve-2026-12345.com")
    assert cand is not None
    assert "pattern:cve-id" in cand.reasons


@pytest.mark.parametrize(
    "domain",
    ["shellfishmarket.com", "grassroots.org", "nutshell.io", "example.com", "rootbeerco.com"],
)
def test_benign_names_are_dropped(domain):
    assert is_candidate(domain) is None


def test_single_weak_token_stays_below_threshold():
    assert score("myshell.com").score < 0.5
    assert is_candidate("myshell.com") is None


def test_multiple_weak_tokens_add_up():
    cand = is_candidate("pwn-exploit-lab.com")
    assert cand is not None


def test_prefilter_never_drops_a_candidate():
    import itertools
    import random

    from radar.filters import PREFILTER, PREFILTER_BYTES, WEAK_TOKENS, X2_TARGETS, X_SUFFIXES

    names = []
    for product in ("react", "nfs", "IIS", "kube-api"):
        for t in X2_TARGETS:
            names += [f"{product}2{t}.com", f"{product}-to-{t}.io", f"www.{product}TO{t.upper()}.dev"]
        names += [f"{product}{s}.com" for s in X_SUFFIXES]
        names += [f"{product}-{s.upper()}.net" for s in X_SUFFIXES]
    names += [f"{a}{b}.com" for a, b in itertools.permutations(WEAK_TOKENS, 2)]
    names += ["cve-2026-12345.com", "CVE202612345.org", "rcexploit.com"]
    rng = random.Random(7)
    pieces = [*WEAK_TOKENS, *X2_TARGETS, *X_SUFFIXES, "2", "to", "-", "cve", "2026", "a", "x9", "shellfish"]
    names += ["".join(rng.choices(pieces, k=rng.randint(1, 4))) + ".com" for _ in range(20000)]

    candidates = [n for n in names if is_candidate(n)]
    assert len(candidates) > 1000
    for name in candidates:
        assert PREFILTER.search(name), name
        assert PREFILTER_BYTES.search(name.encode()), name


def test_prefilter_skips_ordinary_names():
    from radar.filters import PREFILTER

    assert not PREFILTER.search("example.com")
    assert not PREFILTER.search("mail.google.com")
