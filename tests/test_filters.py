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


NOISE_FROM_LETS_ENCRYPT = (
    "aetherstorm barrierbreak browserbreak chorus-escape coldpoison datastorm daybreak "
    "elsenioreslaverdadlavidaynosequemaslolrandoom flathammer fontsmash gasleak glide-shock "
    "lilyolsenofleak linebreak loansandstorm medescape monroeshock neurobreak newsbreak "
    "newyearbreak soapplotleak tectostorm theblackstorm theperfectstorm treescape voidravenstorm wordhammer "
    "albertoroot borntoown notariacatorce properties2own rentingtoown"
).split()


@pytest.mark.parametrize("label", NOISE_FROM_LETS_ENCRYPT)
def test_ct_gate_drops_observed_noise(label):
    from radar.filters import is_candidate_ct

    assert is_candidate(f"{label}.com")  # the broad filter still takes them (NRD)
    assert is_candidate_ct(f"{label}.com") is None


@pytest.mark.parametrize(
    "label",
    ["heartbleed", "shellshock", "citrixbleed", "zenbleed", "rowhammer", "cloudbleed", "react2shell",
     "ssh2root", "nginx2shell", "sap-to-rce", "iisbleed", "codesysbleed", "nfsleak", "kubeescape",
     "dockerescape", "dnspoison", "clickjacking", "wifibreak", "tlsbreak", "redis2bleed", "cve-2026-12345",
     "pwnrootleak", "nfs2shell", "codesys2shell", "nginx-to-root", "sap2own", "log4shell"],
)
def test_ct_gate_keeps_real_and_plausible_names(label):
    from radar.filters import is_candidate_ct

    assert is_candidate_ct(f"{label}.com"), label


def test_ct_gate_is_subset_of_broad_filter():
    import random

    from radar.filters import X2_TARGETS, X_SUFFIXES, is_candidate_ct

    rng = random.Random(3)
    pieces = [*X2_TARGETS, *X_SUFFIXES, "nginx", "tree", "2", "cve", "2026", "pwn", "root", "-"]
    for _ in range(5000):
        name = "".join(rng.choices(pieces, k=rng.randint(1, 4))) + ".io"
        if is_candidate_ct(name):
            assert is_candidate(name), name


def test_ct_vocabulary_is_clean():
    import re

    from radar.ct_vocab import CT_PRODUCT_VOCAB

    assert len(CT_PRODUCT_VOCAB) == len(set(CT_PRODUCT_VOCAB))
    assert all(re.fullmatch(r"[a-z0-9]+", v) for v in CT_PRODUCT_VOCAB)


@pytest.mark.parametrize(
    ("domain", "product"),
    [("log4shell.com", "log"), ("spring4shell.io", "spring"), ("citrixbleed2.com", "citrix"),
     ("proxyshell.com", "proxy"), ("exchange-shell.net", "exchange")],
)
def test_filter_catches_known_real_names(domain, product):
    from radar.filters import PREFILTER, is_candidate_ct

    cand = is_candidate(domain)
    assert cand and cand.product_hint == product
    assert is_candidate_ct(domain)
    assert PREFILTER.search(domain)


@pytest.mark.parametrize("domain", ["powershell.com", "seashell.com", "nutshell.io"])
def test_product_shell_needs_a_known_product(domain):
    assert is_candidate(domain) is None
