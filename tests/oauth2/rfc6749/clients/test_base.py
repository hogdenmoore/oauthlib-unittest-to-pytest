# MIGRATION: {"stage":"DONE","attempts":12,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import datetime
from unittest.mock import patch
from collections import Counter

import pytest
import urllib.parse as urlparse

from oauthlib import common
from oauthlib.oauth2 import Client, InsecureTransportError, TokenExpiredError
from oauthlib.oauth2.rfc6749 import utils
from oauthlib.oauth2.rfc6749.clients import AUTH_HEADER, BODY, URI_QUERY

# ----------------------------------------------------------------------
# Helper assertions that were originally provided by the custom TestCase
# ----------------------------------------------------------------------


def assert_url_equal(a, b, parse_fragment=False):
    """Assert that two URLs are equal, ignoring order of query parameters."""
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
    """Assert that two www-form-urlencoded bodies contain the same parameters,
    regardless of order."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


# ----------------------------------------------------------------------
# Helper functions used to keep test_add_bearer_token under the ruff statement limit
# ----------------------------------------------------------------------


def _bearer_invalid_token_type(test):
    client = Client(test.client_id, token_type="invalid")
    with pytest.raises(ValueError, match=r".*"):
        client.add_token(test.uri)


def _bearer_case_insensitive(test):
    client = Client(
        test.client_id,
        access_token=test.access_token,
        token_type="bEAreR",
    )
    uri, headers, body = client.add_token(test.uri, body=test.body, headers=test.headers)
    assert_url_equal(uri, test.uri)
    assert_form_body_equal(body, test.body)
    assert headers == test.bearer_header


def _bearer_non_https(test):
    insecure_uri = "http://example.com/path?query=world"
    client = Client(test.client_id, access_token=test.access_token, token_type="Bearer")
    with pytest.raises(InsecureTransportError):
        client.add_token(insecure_uri, body=test.body, headers=test.headers)


def _bearer_missing_token(test):
    client = Client(test.client_id)
    with pytest.raises(ValueError, match=r".*"):
        client.add_token(test.uri)


def _bearer_expired_token(test):
    expired = 523549800
    expired_token = {"expires_at": expired}
    client = Client(
        test.client_id,
        token=expired_token,
        access_token=test.access_token,
        token_type="Bearer",
    )
    with pytest.raises(TokenExpiredError):
        client.add_token(test.uri, body=test.body, headers=test.headers)


def _bearer_default_placement(test):
    client = Client(test.client_id, access_token=test.access_token)
    uri, headers, body = client.add_token(test.uri, body=test.body, headers=test.headers)
    assert_url_equal(uri, test.uri)
    assert_form_body_equal(body, test.body)
    assert headers == test.bearer_header


def _bearer_default_placement_header(test):
    client = Client(
        test.client_id,
        access_token=test.access_token,
        default_token_placement=AUTH_HEADER,
    )
    uri, headers, body = client.add_token(test.uri, body=test.body, headers=test.headers)
    assert_url_equal(uri, test.uri)
    assert_form_body_equal(body, test.body)
    assert headers == test.bearer_header


def _bearer_default_placement_query(test):
    client = Client(
        test.client_id,
        access_token=test.access_token,
        default_token_placement=URI_QUERY,
    )
    uri, headers, body = client.add_token(test.uri, body=test.body, headers=test.headers)
    assert_url_equal(uri, test.bearer_query)
    assert_form_body_equal(body, test.body)
    assert headers == test.headers


def _bearer_default_placement_body(test):
    client = Client(
        test.client_id,
        access_token=test.access_token,
        default_token_placement=BODY,
    )
    uri, headers, body = client.add_token(test.uri, body=test.body, headers=test.headers)
    assert_url_equal(uri, test.uri)
    assert_form_body_equal(body, test.bearer_body)
    assert headers == test.headers


def _bearer_specific_placement(test, placement, expected_uri, expected_body, expected_headers):
    client = Client(test.client_id, access_token=test.access_token)
    uri, headers, body = client.add_token(
        test.uri,
        body=test.body,
        headers=test.headers,
        token_placement=placement,
    )
    assert_url_equal(uri, expected_uri)
    assert_form_body_equal(body, expected_body)
    assert headers == expected_headers


def _bearer_invalid_placement(test):
    client = Client(test.client_id, access_token=test.access_token)
    with pytest.raises(ValueError, match=r".*"):
        client.add_token(
            test.uri,
            body=test.body,
            headers=test.headers,
            token_placement="invalid",
        )
    client = Client(
        test.client_id,
        access_token=test.access_token,
        default_token_placement="invalid",
    )
    with pytest.raises(ValueError, match=r".*"):
        client.add_token(test.uri, body=test.body, headers=test.headers)


# ----------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------


class ClientTest:
    __test__ = True  # ensure pytest collects this class despite its name

    client_id = "someclientid"
    uri = "https://example.com/path?query=world"
    body = "not=empty"
    headers = {}
    access_token = "token"
    mac_key = "secret"

    bearer_query = uri + "&access_token=" + access_token
    bearer_header = {"Authorization": "Bearer " + access_token}
    bearer_body = body + "&access_token=" + access_token

    mac_00_header = {"Authorization": 'MAC id="' + access_token + '", nonce="0:abc123", bodyhash="Yqyso8r3hR5Nm1ZFv+6AvNHrxjE=", mac="0X6aACoBY0G6xgGZVJ1IeE8dF9k="'}
    mac_01_header = {"Authorization": 'MAC id="' + access_token + '", ts="123456789", nonce="abc123", mac="Xuk+9oqaaKyhitkgh1CD0xrI6+s="'}

    # ------------------------------------------------------------------
    # xunit style fixtures for cleanup support (replicates TestCase.addCleanup)
    # ------------------------------------------------------------------

    def setup_method(self):
        self._cleanups = []

    def teardown_method(self):
        for func, args, kwargs in self._cleanups:
            func(*args, **kwargs)

    def add_cleanup(self, func, *args, **kwargs):
        self._cleanups.append((func, args, kwargs))

    # ------------------------------------------------------------------
    # Test methods
    # ------------------------------------------------------------------

    def test_add_bearer_token(self):
        """Test a number of bearer token placements"""

        _bearer_invalid_token_type(self)
        _bearer_case_insensitive(self)
        _bearer_non_https(self)
        _bearer_missing_token(self)
        _bearer_expired_token(self)

        _bearer_default_placement(self)
        _bearer_default_placement_header(self)
        _bearer_default_placement_query(self)
        _bearer_default_placement_body(self)

        _bearer_specific_placement(
            self,
            AUTH_HEADER,
            self.uri,
            self.body,
            self.bearer_header,
        )
        _bearer_specific_placement(
            self,
            URI_QUERY,
            self.bearer_query,
            self.body,
            self.headers,
        )
        _bearer_specific_placement(
            self,
            BODY,
            self.uri,
            self.bearer_body,
            self.headers,
        )
        _bearer_invalid_placement(self)

    def test_add_mac_token(self):
        # Missing access token
        client = Client(self.client_id, token_type="MAC")
        with pytest.raises(ValueError, match=r".*"):
            client.add_token(self.uri)

        # Invalid hash algorithm
        client = Client(
            self.client_id,
            token_type="MAC",
            access_token=self.access_token,
            mac_key=self.mac_key,
            mac_algorithm="hmac-sha-2",
        )
        with pytest.raises(ValueError, match=r".*"):
            client.add_token(self.uri)

        # Freeze time-related helpers
        orig_generate_timestamp = common.generate_timestamp
        orig_generate_nonce = common.generate_nonce
        orig_generate_age = utils.generate_age
        self.add_cleanup(setattr, common, "generate_timestamp", orig_generate_timestamp)
        self.add_cleanup(setattr, common, "generate_nonce", orig_generate_nonce)
        self.add_cleanup(setattr, utils, "generate_age", orig_generate_age)

        common.generate_timestamp = lambda: "123456789"
        common.generate_nonce = lambda: "abc123"
        utils.generate_age = lambda *args, **kwargs: 0

        # Add the Authorization header (draft 00)
        client = Client(
            self.client_id,
            token_type="MAC",
            access_token=self.access_token,
            mac_key=self.mac_key,
            mac_algorithm="hmac-sha-1",
        )
        uri, headers, body = client.add_token(
            self.uri,
            body=self.body,
            headers=self.headers,
            issue_time=datetime.datetime.now(),
        )
        assert uri == self.uri
        assert body == self.body
        assert headers == self.mac_00_header

        # Non-HTTPS
        insecure_uri = "http://example.com/path?query=world"
        with pytest.raises(InsecureTransportError):
            client.add_token(
                insecure_uri,
                body=self.body,
                headers=self.headers,
                issue_time=datetime.datetime.now(),
            )

        # Expired token
        expired = 523549800
        expired_token = {"expires_at": expired}
        client = Client(
            self.client_id,
            token=expired_token,
            token_type="MAC",
            access_token=self.access_token,
            mac_key=self.mac_key,
            mac_algorithm="hmac-sha-1",
        )
        with pytest.raises(TokenExpiredError):
            client.add_token(
                self.uri,
                body=self.body,
                headers=self.headers,
                issue_time=datetime.datetime.now(),
            )

        # Add the Authorization header (draft 01)
        client = Client(
            self.client_id,
            token_type="MAC",
            access_token=self.access_token,
            mac_key=self.mac_key,
            mac_algorithm="hmac-sha-1",
        )
        uri, headers, body = client.add_token(self.uri, body=self.body, headers=self.headers, draft=1)
        assert uri == self.uri
        assert body == self.body
        assert headers == self.mac_01_header

        # Non-HTTPS (draft 1)
        insecure_uri = "http://example.com/path?query=world"
        with pytest.raises(InsecureTransportError):
            client.add_token(
                insecure_uri,
                body=self.body,
                headers=self.headers,
                draft=1,
            )

        # Expired token (draft 1)
        expired = 523549800
        expired_token = {"expires_at": expired}
        client = Client(
            self.client_id,
            token=expired_token,
            token_type="MAC",
            access_token=self.access_token,
            mac_key=self.mac_key,
            mac_algorithm="hmac-sha-1",
        )
        with pytest.raises(TokenExpiredError):
            client.add_token(
                self.uri,
                body=self.body,
                headers=self.headers,
                draft=1,
            )

    def test_revocation_request(self):
        client = Client(self.client_id)

        url = "https://example.com/revoke"
        token = "foobar"

        # Valid request
        u, h, b = client.prepare_token_revocation_request(url, token)
        assert u == url
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert b == f"token={token}&token_type_hint=access_token"

        # Non-HTTPS revocation endpoint
        with pytest.raises(InsecureTransportError):
            client.prepare_token_revocation_request("http://example.com/revoke", token)

        u, h, b = client.prepare_token_revocation_request(url, token, token_type_hint="refresh_token")
        assert u == url
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert b == f"token={token}&token_type_hint=refresh_token"

        # JSONP
        u, h, b = client.prepare_token_revocation_request(url, token, callback="hello.world")
        assert_url_equal(
            u,
            f"{url}?callback=hello.world&token={token}&token_type_hint=access_token",
        )
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert b == ""

    def test_prepare_authorization_request(self):
        redirect_url = "https://example.com/callback/"
        scopes = "read"
        auth_url = "https://example.com/authorize/"
        state = "fake_state"

        client = Client(
            self.client_id,
            redirect_url=redirect_url,
            scope=scopes,
            state=state,
        )

        # Non-HTTPS
        with pytest.raises(InsecureTransportError):
            client.prepare_authorization_request("http://example.com/authorize/")

        # NotImplementedError
        with pytest.raises(NotImplementedError):
            client.prepare_authorization_request(auth_url)

    def test_prepare_token_request(self):
        redirect_url = "https://example.com/callback/"
        scopes = "read"
        token_url = "https://example.com/token/"
        state = "fake_state"

        client = Client(self.client_id, scope=scopes, state=state)

        # Non-HTTPS
        with pytest.raises(InsecureTransportError):
            client.prepare_token_request("http://example.com/token/")

        # NotImplementedError
        with pytest.raises(NotImplementedError):
            client.prepare_token_request(token_url)

    def test_prepare_refresh_token_request(self):
        client = Client(self.client_id)

        url = "https://example.com/revoke"
        token = "foobar"
        scope = "extra_scope"

        u, h, b = client.prepare_refresh_token_request(url, token)
        assert u == url
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert_form_body_equal(b, f"grant_type=refresh_token&refresh_token={token}")

        # Non-HTTPS revocation endpoint
        with pytest.raises(InsecureTransportError):
            client.prepare_refresh_token_request("http://example.com/revoke", token)

        # provide extra scope
        u, h, b = client.prepare_refresh_token_request(url, token, scope=scope)
        assert u == url
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert_form_body_equal(
            b,
            f"grant_type=refresh_token&scope={scope}&refresh_token={token}",
        )

        # provide scope while init
        client = Client(self.client_id, scope=scope)
        u, h, b = client.prepare_refresh_token_request(url, token, scope=scope)
        assert u == url
        assert h == {"Content-Type": "application/x-www-form-urlencoded"}
        assert_form_body_equal(
            b,
            f"grant_type=refresh_token&scope={scope}&refresh_token={token}",
        )

    def test_create_code_verifier_min_length(self):
        client = Client(self.client_id)
        length = 43
        code_verifier = client.create_code_verifier(length=length)
        assert client.code_verifier == code_verifier

    def test_create_code_verifier_max_length(self):
        client = Client(self.client_id)
        length = 128
        code_verifier = client.create_code_verifier(length=length)
        assert client.code_verifier == code_verifier

    def test_create_code_verifier_length(self):
        client = Client(self.client_id)
        length = 96
        code_verifier = client.create_code_verifier(length=length)
        assert len(code_verifier) == length

    def test_create_code_challenge_plain(self):
        client = Client(self.client_id)
        code_verifier = client.create_code_verifier(length=128)
        code_challenge_plain = client.create_code_challenge(code_verifier=code_verifier)

        # if no code_challenge_method specified, code_challenge = code_verifier
        assert code_challenge_plain == client.code_verifier
        assert client.code_challenge_method == "plain"

    def test_create_code_challenge_s256(self):
        client = Client(self.client_id)
        code_verifier = client.create_code_verifier(length=128)
        code_challenge_s256 = client.create_code_challenge(code_verifier=code_verifier, code_challenge_method="S256")
        assert code_challenge_s256 == client.code_challenge

    def test_parse_token_response_expires_at_types(self):
        for _, fieldjson, expected, generated in [
            ("int", 1661185148, 1661185148, 1661185148),
            ("float", 1661185148.6437678, 1661185148.6437678, 1661185148.6437678),
            ("str", '"2006-01-02T15:04:05Z"', "2006-01-02T15:04:05Z", None),
            ("str-as-int", '"1661185148"', 1661185148, 1661185148),
            ("str-as-float", '"1661185148.42"', 1661185148.42, 1661185148.42),
        ]:
            token_json = '{{  "access_token":"2YotnFZFEjr1zCsicMWpAA",    "token_type":"example",    "expires_at":{expires_at},    "scope":"/profile",    "example_parameter":"example_value"}}'.format(expires_at=fieldjson)
            client = Client(self.client_id)
            response = client.parse_request_body_response(token_json, scope=["/profile"])
            assert response["expires_at"] == expected, "response attribute wrong"
            assert client.expires_at == expected, "client attribute wrong"
            if generated:
                assert client._expires_at == generated, "internal expiration wrong"

    @patch("time.time")
    def test_parse_token_response_generated_expires_at_is_int(self, t):
        t.return_value = 1661185148.6437678
        expected_expires_at = round(t.return_value) + 3600
        token_json = '{   "access_token":"2YotnFZFEjr1zCsicMWpAA",    "token_type":"example",    "expires_in":3600,    "scope":"/profile",    "example_parameter":"example_value"}'

        client = Client(self.client_id)

        response = client.parse_request_body_response(token_json, scope=["/profile"])

        assert response["expires_at"] == expected_expires_at
        assert client._expires_at == expected_expires_at
