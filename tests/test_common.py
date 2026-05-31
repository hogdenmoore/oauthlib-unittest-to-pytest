# MIGRATION: {"stage":"DONE","attempts":8,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import urllib.parse as urlparse
from collections import Counter

import pytest
import oauthlib
from oauthlib.common import (
    CaseInsensitiveDict,
    Request,
    add_params_to_uri,
    extract_params,
    generate_client_id,
    generate_nonce,
    generate_timestamp,
    generate_token,
    urldecode,
)


def assert_url_equal(a, b, parse_fragment=False):
    """URL comparison where query param order is insignificant."""
    parsed_a = urlparse.urlparse(a, allow_fragments=parse_fragment)
    parsed_b = urlparse.urlparse(b, allow_fragments=parse_fragment)
    query_a = urlparse.parse_qsl(parsed_a.query)
    query_b = urlparse.parse_qsl(parsed_b.query)
    if parse_fragment:
        fragment_a = urlparse.parse_qsl(parsed_a.fragment)
        fragment_b = urlparse.parse_qsl(parsed_b.fragment)
        assert Counter(fragment_a) == Counter(fragment_b)
    else:
        assert parsed_a.fragment == parsed_b.fragment
    assert parsed_a.scheme == parsed_b.scheme
    assert parsed_a.netloc == parsed_b.netloc
    assert parsed_a.path == parsed_b.path
    assert parsed_a.params == parsed_b.params
    assert parsed_a.username == parsed_b.username
    assert parsed_a.password == parsed_b.password
    assert parsed_a.hostname == parsed_b.hostname
    assert parsed_a.port == parsed_b.port
    assert Counter(query_a) == Counter(query_b)


def assert_form_body_equal(a, b):
    """Form body comparison where order is insignificant."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


PARAMS_DICT = {"foo": "bar", "baz": "123"}
PARAMS_TWOTUPLE = [("foo", "bar"), ("baz", "123")]
PARAMS_FORMENCODED = "foo=bar&baz=123"
URI = "http://www.someuri.com"


class TestEncoding:
    def test_urldecode(self):
        assert Counter(urldecode("")) == Counter([])
        assert Counter(urldecode("=")) == Counter([("", "")])
        assert Counter(urldecode("%20")) == Counter([(" ", "")])
        assert Counter(urldecode("+")) == Counter([(" ", "")])
        assert Counter(urldecode("c2")) == Counter([("c2", "")])
        assert Counter(urldecode("c2=")) == Counter([("c2", "")])
        assert Counter(urldecode("foo=bar")) == Counter([("foo", "bar")])
        assert Counter(urldecode("foo_%20~=.bar-")) == Counter([("foo_ ~", ".bar-")])
        assert Counter(urldecode("foo=1,2,3")) == Counter([("foo", "1,2,3")])
        assert Counter(urldecode("foo=(1,2,3)")) == Counter([("foo", "(1,2,3)")])
        assert Counter(urldecode("foo=bar.*")) == Counter([("foo", "bar.*")])
        assert Counter(urldecode("foo=bar@spam")) == Counter([("foo", "bar@spam")])
        assert Counter(urldecode("foo=bar/baz")) == Counter([("foo", "bar/baz")])
        assert Counter(urldecode("foo=bar?baz")) == Counter([("foo", "bar?baz")])
        assert Counter(urldecode("foo=bar's")) == Counter([("foo", "bar's")])
        assert Counter(urldecode("foo=$")) == Counter([("foo", "$")])
        with pytest.raises(ValueError, match="non urlencoded"):
            urldecode("foo bar")
        with pytest.raises(ValueError, match="Invalid hex encoding"):
            urldecode("%R")
        with pytest.raises(ValueError, match="Invalid hex encoding"):
            urldecode("%RA")
        with pytest.raises(ValueError, match="Invalid hex encoding"):
            urldecode("%AR")
        with pytest.raises(ValueError, match="Invalid hex encoding"):
            urldecode("%RR")


class TestParameter:
    def test_extract_params_dict(self):
        assert Counter(extract_params(PARAMS_DICT)) == Counter(PARAMS_TWOTUPLE)

    def test_extract_params_twotuple(self):
        assert Counter(extract_params(PARAMS_TWOTUPLE)) == Counter(PARAMS_TWOTUPLE)

    def test_extract_params_formencoded(self):
        assert Counter(extract_params(PARAMS_FORMENCODED)) == Counter(PARAMS_TWOTUPLE)

    def test_extract_params_blank_string(self):
        assert Counter(extract_params("")) == Counter([])

    def test_extract_params_empty_list(self):
        assert Counter(extract_params([])) == Counter([])

    def test_extract_non_formencoded_string(self):
        assert extract_params("not a formencoded string") is None

    def test_extract_invalid(self):
        assert extract_params(object()) is None
        assert extract_params([("")]) is None

    def test_add_params_to_uri(self):
        correct = f"{URI}?{PARAMS_FORMENCODED}"
        assert_url_equal(add_params_to_uri(URI, PARAMS_DICT), correct)
        assert_url_equal(add_params_to_uri(URI, PARAMS_TWOTUPLE), correct)


class TestGenerator:
    def test_generate_timestamp(self):
        timestamp = generate_timestamp()
        assert isinstance(timestamp, str)
        assert int(timestamp)
        assert int(timestamp) > 1331672335

    def test_generate_nonce(self):
        """Ping me (ib-lundgren) when you discover how to test randomness."""
        nonce = generate_nonce()
        for _ in range(50):
            assert nonce != generate_nonce()

    def test_generate_token(self):
        token = generate_token()
        assert len(token) == 30

        token = generate_token(length=44)
        assert len(token) == 44

        token = generate_token(length=6, chars="python")
        assert len(token) == 6
        for c in token:
            assert c in "python"

    def test_generate_client_id(self):
        client_id = generate_client_id()
        assert len(client_id) == 30

        client_id = generate_client_id(length=44)
        assert len(client_id) == 44

        client_id = generate_client_id(length=6, chars="python")
        assert len(client_id) == 6
        for c in client_id:
            assert c in "python"


class TestRequest:
    def test_non_unicode_params(self):
        r = Request(
            b"http://a.b/path?query",
            http_method=b"GET",
            body=b"you=shall+pass",
            headers={
                b"a": b"b",
            },
        )
        assert r.uri == "http://a.b/path?query"
        assert r.http_method == "GET"
        assert r.body == "you=shall+pass"
        assert r.decoded_body == [("you", "shall pass")]
        assert r.headers == {"a": "b"}

    def test_none_body(self):
        r = Request(URI)
        assert r.decoded_body is None

    def test_empty_list_body(self):
        r = Request(URI, body=[])
        assert r.decoded_body == []

    def test_empty_dict_body(self):
        r = Request(URI, body={})
        assert r.decoded_body == []

    def test_empty_string_body(self):
        r = Request(URI, body="")
        assert r.decoded_body == []

    def test_non_formencoded_string_body(self):
        body = "foo bar"
        r = Request(URI, body=body)
        assert r.decoded_body is None

    def test_param_free_sequence_body(self):
        body = [1, 1, 2, 3, 5, 8, 13]
        r = Request(URI, body=body)
        assert r.decoded_body is None

    def test_list_body(self):
        r = Request(URI, body=PARAMS_TWOTUPLE)
        assert Counter(r.decoded_body) == Counter(PARAMS_TWOTUPLE)

    def test_dict_body(self):
        r = Request(URI, body=PARAMS_DICT)
        assert Counter(r.decoded_body) == Counter(PARAMS_TWOTUPLE)

    def test_getattr_existing_attribute(self):
        r = Request(URI, body="foo bar")
        assert getattr(r, "body") == "foo bar"

    def test_getattr_return_default(self):
        r = Request(URI, body="")
        actual_value = getattr(r, "does_not_exist", "foo bar")
        assert actual_value == "foo bar"

    def test_getattr_raise_attribute_error(self):
        r = Request(URI, body="foo bar")
        with pytest.raises(AttributeError):
            getattr(r, "does_not_exist")

    def test_sanitizing_authorization_header(self):
        r = Request(
            URI,
            headers={"Accept": "application/json", "Authorization": "Basic Zm9vOmJhcg=="},
        )
        assert "Zm9vOmJhcg==" not in repr(r)
        assert "<SANITIZED>" in repr(r)
        # Double-check we didn't modify the underlying object:
        assert r.headers["Authorization"] == "Basic Zm9vOmJhcg=="

    def test_token_body(self):
        payload = "client_id=foo&refresh_token=bar"
        r = Request(URI, body=payload)
        assert "bar" not in repr(r)
        assert "<SANITIZED>" in repr(r)

        payload = "refresh_token=bar&client_id=foo"
        r = Request(URI, body=payload)
        assert "bar" not in repr(r)
        assert "<SANITIZED>" in repr(r)

    def test_password_body(self):
        payload = "username=foo&password=bar"
        r = Request(URI, body=payload)
        assert "bar" not in repr(r)
        assert "<SANITIZED>" in repr(r)

        payload = "password=bar&username=foo"
        r = Request(URI, body=payload)
        assert "bar" not in repr(r)
        assert "<SANITIZED>" in repr(r)

    def test_headers_params(self):
        r = Request(URI, headers={"token": "foobar"}, body="token=banana")
        assert r.headers["token"] == "foobar"
        assert r.token == "banana"

    def test_resource_param_from_body(self):
        """RFC 8707: resource parameter should be accessible via request.resource."""
        r = Request(
            URI,
            http_method="POST",
            body="grant_type=authorization_code&resource=https%3A%2F%2Fapi.example.com",
        )
        assert r.resource == "https://api.example.com"

    def test_resource_param_from_query(self):
        """RFC 8707: resource parameter in query string should be accessible."""
        r = Request(URI + "?resource=https%3A%2F%2Fapi.example.com")
        assert r.resource == "https://api.example.com"

    def test_resource_param_defaults_to_none(self):
        """RFC 8707: resource should be None when not provided."""
        r = Request(URI, body="grant_type=authorization_code")
        assert r.resource is None

    def test_sanitized_request_non_debug_mode(self):
        """make sure requests are sanitized when in non debug mode.
        For the debug mode, the other tests checking sanitization should prove
        that debug mode is working.
        """
        try:
            oauthlib.set_debug(False)
            r = Request(URI, headers={"token": "foobar"}, body="token=banana")
            assert "token" not in repr(r)
            assert "SANITIZED" in repr(r)
        finally:
            # set flag back for other tests
            oauthlib.set_debug(True)


class TestCaseInsensitiveDict:
    def test_basic(self):
        cid = CaseInsensitiveDict({})
        cid["a"] = "b"
        cid["c"] = "d"
        del cid["c"]
        assert cid["A"] == "b"
        assert cid["a"] == "b"

    def test_update(self):
        cid = CaseInsensitiveDict({})
        cid.update({"KeY": "value"})
        assert cid["kEy"] == "value"
