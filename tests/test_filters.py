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
