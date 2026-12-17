import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phishwraith.features import FEATURE_NAMES, extract_features, feature_vector
from phishwraith.email_scan import extract_urls


def test_vector_matches_feature_names():
    assert len(feature_vector("https://example.com")) == len(FEATURE_NAMES)


def test_ip_host_and_at_symbol():
    f = extract_features("http://192.168.1.5/login@x")
    assert f["has_ip_host"] == 1 and f["has_at_symbol"] == 1 and f["has_https"] == 0


def test_subdomains_and_multipart_tld():
    assert extract_features("https://a.b.example.co.uk")["subdomain_count"] == 2
    assert extract_features("https://www.example.com")["subdomain_count"] == 1


def test_scheme_less_url_ok():
    assert extract_features("example.com/path")["path_depth"] == 1


def test_extract_urls_from_email():
    text = "Click http://evil.tk/login. or visit www.good.com!"
    assert extract_urls(text) == ["http://evil.tk/login", "www.good.com"]
