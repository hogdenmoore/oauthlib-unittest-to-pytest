# MIGRATION: {"stage":"DONE","attempts":9,"tier":0,"model":"openai/gpt-oss-120b"}
import os
import urllib.parse as urlparse
from collections import Counter

import pytest
from unittest.mock import patch

from oauthlib import signals
from oauthlib.oauth2.rfc6749.errors import *
from oauthlib.oauth2.rfc6749.parameters import *


# Helper functions replicating custom TestCase assertions
def assert_url_equal(a, b, parse_fragment=False):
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
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


@pytest.fixture(autouse=True)
def _patch_time(monkeypatch):
    """Patch time.time globally for all tests in this module."""
    monkeypatch.setattr("time.time", lambda: 1000)


@patch("time.time", new=lambda: 1000)
class TestParameterTests:
    state = "xyz"
    auth_base = {
        "uri": "https://server.example.com/authorize",
        "client_id": "s6BhdRkqt3",
        "redirect_uri": "https://client.example.com/cb",
        "state": state,
        "scope": "photos",
    }
    list_scope = ["list", "of", "scopes"]

    auth_grant = {"response_type": "code"}
    auth_grant_pkce = {
        "response_type": "code",
        "code_challenge": "code_challenge",
        "code_challenge_method": "code_challenge_method",
    }
    auth_grant_list_scope = {}
    auth_implicit = {"response_type": "token", "extra": "extra"}
    auth_implicit_list_scope = {}

    def setup_method(self):
        self.auth_grant.update(self.auth_base)
        self.auth_grant_pkce.update(self.auth_base)
        self.auth_implicit.update(self.auth_base)
        self.auth_grant_list_scope.update(self.auth_grant)
        self.auth_grant_list_scope["scope"] = self.list_scope
        self.auth_implicit_list_scope.update(self.auth_implicit)
        self.auth_implicit_list_scope["scope"] = self.list_scope

    auth_base_uri = "https://server.example.com/authorize?response_type={0}&client_id=s6BhdRkqt3&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&scope={1}&state={2}{3}"

    auth_base_uri_pkce = "https://server.example.com/authorize?response_type={0}&client_id=s6BhdRkqt3&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&scope={1}&state={2}{3}&code_challenge={4}&code_challenge_method={5}"

    auth_grant_uri = auth_base_uri.format("code", "photos", state, "")
    auth_grant_uri_pkce = auth_base_uri_pkce.format("code", "photos", state, "", "code_challenge", "code_challenge_method")
    auth_grant_uri_list_scope = auth_base_uri.format("code", "list+of+scopes", state, "")
    auth_implicit_uri = auth_base_uri.format("token", "photos", state, "&extra=extra")
    auth_implicit_uri_list_scope = auth_base_uri.format("token", "list+of+scopes", state, "&extra=extra")

    grant_body = {
        "grant_type": "authorization_code",
        "code": "SplxlOBeZQQYbYS6WxSbIA",
        "redirect_uri": "https://client.example.com/cb",
    }
    grant_body_pkce = {
        "grant_type": "authorization_code",
        "code": "SplxlOBeZQQYbYS6WxSbIA",
        "redirect_uri": "https://client.example.com/cb",
        "code_verifier": "code_verifier",
    }
    grant_body_scope = {"scope": "photos"}
    grant_body_list_scope = {"scope": list_scope}
    auth_grant_body = "grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb"
    auth_grant_body_pkce = auth_grant_body + "&code_verifier=code_verifier"
    auth_grant_body_scope = auth_grant_body + "&scope=photos"
    auth_grant_body_list_scope = auth_grant_body + "&scope=list+of+scopes"

    pwd_body = {"grant_type": "password", "username": "johndoe", "password": "A3ddj3w"}
    password_body = "grant_type=password&username=johndoe&password=A3ddj3w"

    cred_grant = {"grant_type": "client_credentials"}
    cred_body = "grant_type=client_credentials"

    grant_response = "https://client.example.com/cb?code=SplxlOBeZQQYbYS6WxSbIA&state=xyz"
    grant_dict = {"code": "SplxlOBeZQQYbYS6WxSbIA", "state": state}

    error_nocode = "https://client.example.com/cb?state=xyz"
    error_nostate = "https://client.example.com/cb?code=SplxlOBeZQQYbYS6WxSbIA"
    error_wrongstate = "https://client.example.com/cb?code=SplxlOBeZQQYbYS6WxSbIA&state=abc"
    error_denied = "https://client.example.com/cb?error=access_denied&state=xyz"
    error_invalid = "https://client.example.com/cb?error=invalid_request&state=xyz"

    implicit_base = "https://example.com/cb#access_token=2YotnFZFEjr1zCsicMWpAA&scope=abc&"
    implicit_response = implicit_base + "state={}&token_type=example&expires_in=3600".format(state)
    implicit_notype = implicit_base + "state={}&expires_in=3600".format(state)
    implicit_wrongstate = implicit_base + "state={}&token_type=exampleexpires_in=3600".format("invalid")
    implicit_nostate = implicit_base + "token_type=example&expires_in=3600"
    implicit_notoken = "https://example.com/cb#state=xyz&token_type=example&expires_in=3600"

    implicit_dict = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "state": state,
        "token_type": "example",
        "expires_in": 3600,
        "expires_at": 4600,
        "scope": ["abc"],
    }

    json_response = '{ "access_token": "2YotnFZFEjr1zCsicMWpAA",  "token_type": "example",  "expires_in": 3600,  "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",  "example_parameter": "example_value",  "scope":"abc def"}'
    json_response_noscope = '{ "access_token": "2YotnFZFEjr1zCsicMWpAA",  "token_type": "example",  "expires_in": 3600,  "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",  "example_parameter": "example_value" }'
    json_response_noexpire = '{ "access_token": "2YotnFZFEjr1zCsicMWpAA",  "token_type": "example",  "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",  "example_parameter": "example_value"}'
    json_response_expirenull = '{ "access_token": "2YotnFZFEjr1zCsicMWpAA",  "token_type": "example", "expires_in": null,  "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",  "example_parameter": "example_value"}'

    json_custom_error = '{ "error": "incorrect_client_credentials" }'
    json_error = '{ "error": "access_denied" }'

    json_notoken = '{ "token_type": "example",  "expires_in": 3600,  "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",  "example_parameter": "example_value" }'

    json_notype = '{  "access_token": "2YotnFZFEjr1zCsicMWpAA",   "expires_in": 3600,   "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",   "example_parameter": "example_value" }'

    json_dict = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "token_type": "example",
        "expires_in": 3600,
        "expires_at": 4600,
        "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",
        "example_parameter": "example_value",
        "scope": ["abc", "def"],
    }

    json_noscope_dict = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "token_type": "example",
        "expires_in": 3600,
        "expires_at": 4600,
        "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",
        "example_parameter": "example_value",
    }

    json_noexpire_dict = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "token_type": "example",
        "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",
        "example_parameter": "example_value",
    }

    json_notype_dict = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "expires_in": 3600,
        "expires_at": 4600,
        "refresh_token": "tGzv3JOkF0XG5Qx2TlKWIA",
        "example_parameter": "example_value",
    }

    url_encoded_response = "access_token=2YotnFZFEjr1zCsicMWpAA&token_type=example&expires_in=3600&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA&example_parameter=example_value&scope=abc def"

    url_encoded_error = "error=access_denied"

    url_encoded_notoken = "token_type=example&expires_in=3600&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA&example_parameter=example_value"

    def test_prepare_grant_uri(self):
        """Verify correct authorization URI construction."""
        assert_url_equal(prepare_grant_uri(**self.auth_grant), self.auth_grant_uri)
        assert_url_equal(prepare_grant_uri(**self.auth_grant_list_scope), self.auth_grant_uri_list_scope)
        assert_url_equal(prepare_grant_uri(**self.auth_implicit), self.auth_implicit_uri)
        assert_url_equal(prepare_grant_uri(**self.auth_implicit_list_scope), self.auth_implicit_uri_list_scope)
        assert_url_equal(prepare_grant_uri(**self.auth_grant_pkce), self.auth_grant_uri_pkce)

    def test_prepare_token_request(self):
        """Verify correct access token request body construction."""
        assert_form_body_equal(prepare_token_request(**self.grant_body), self.auth_grant_body)
        assert_form_body_equal(prepare_token_request(**self.pwd_body), self.password_body)
        assert_form_body_equal(prepare_token_request(**self.cred_grant), self.cred_body)
        assert_form_body_equal(prepare_token_request(**self.grant_body_pkce), self.auth_grant_body_pkce)

    def test_grant_response(self):
        """Verify correct parameter parsing and validation for auth code responses."""
        params = parse_authorization_code_response(self.grant_response)
        assert params == self.grant_dict
        params = parse_authorization_code_response(self.grant_response, state=self.state)
        assert params == self.grant_dict

        with pytest.raises(MissingCodeError):
            parse_authorization_code_response(self.error_nocode)
        with pytest.raises(AccessDeniedError):
            parse_authorization_code_response(self.error_denied)
        with pytest.raises(InvalidRequestFatalError):
            parse_authorization_code_response(self.error_invalid)
        with pytest.raises(MismatchingStateError):
            parse_authorization_code_response(self.error_nostate, state=self.state)
        with pytest.raises(MismatchingStateError):
            parse_authorization_code_response(self.error_wrongstate, state=self.state)

    def test_implicit_token_response(self):
        """Verify correct parameter parsing and validation for implicit responses."""
        assert parse_implicit_response(self.implicit_response) == self.implicit_dict
        with pytest.raises(MissingTokenError):
            parse_implicit_response(self.implicit_notoken)
        with pytest.raises(ValueError, match="state"):
            parse_implicit_response(self.implicit_nostate, state=self.state)
        with pytest.raises(ValueError, match="state"):
            parse_implicit_response(self.implicit_wrongstate, state=self.state)

    def test_custom_json_error(self):
        with pytest.raises(CustomOAuth2Error):
            parse_token_response(self.json_custom_error)

    def test_json_token_response(self):
        """Verify correct parameter parsing and validation for token responses."""
        assert parse_token_response(self.json_response) == self.json_dict
        with pytest.raises(AccessDeniedError):
            parse_token_response(self.json_error)
        with pytest.raises(MissingTokenError):
            parse_token_response(self.json_notoken)

        assert parse_token_response(self.json_response_noscope, scope=["all", "the", "scopes"]) == self.json_noscope_dict
        assert parse_token_response(self.json_response_noexpire) == self.json_noexpire_dict
        assert parse_token_response(self.json_response_expirenull) == self.json_noexpire_dict

        scope_changes_recorded = []

        def record_scope_change(sender, message, old, new):
            scope_changes_recorded.append((message, old, new))

        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
        signals.scope_changed.connect(record_scope_change)
        try:
            parse_token_response(self.json_response, scope="aaa")
            assert len(scope_changes_recorded) == 1
            message, old, new = scope_changes_recorded[0]
            for scope in new + old:
                assert scope in message
            assert old == ["aaa"]
            assert set(new) == {"abc", "def"}
        finally:
            signals.scope_changed.disconnect(record_scope_change)
        del os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"]

    def test_json_token_notype(self):
        """Verify strict token type parsing only when configured."""
        assert parse_token_response(self.json_notype) == self.json_notype_dict
        try:
            os.environ["OAUTHLIB_STRICT_TOKEN_TYPE"] = "1"
            with pytest.raises(MissingTokenTypeError):
                parse_token_response(self.json_notype)
        finally:
            del os.environ["OAUTHLIB_STRICT_TOKEN_TYPE"]

    def test_url_encoded_token_response(self):
        """Verify fallback parameter parsing and validation for token responses."""
        assert parse_token_response(self.url_encoded_response) == self.json_dict
        with pytest.raises(AccessDeniedError):
            parse_token_response(self.url_encoded_error)
        with pytest.raises(MissingTokenError):
            parse_token_response(self.url_encoded_notoken)

        scope_changes_recorded = []

        def record_scope_change(sender, message, old, new):
            scope_changes_recorded.append((message, old, new))

        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
        signals.scope_changed.connect(record_scope_change)
        try:
            token = parse_token_response(self.url_encoded_response, scope="aaa")
            assert len(scope_changes_recorded) == 1
            message, old, new = scope_changes_recorded[0]
            for scope in new + old:
                assert scope in message
            assert old == ["aaa"]
            assert set(new) == {"abc", "def"}
        finally:
            signals.scope_changed.disconnect(record_scope_change)
        del os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"]

    def test_parse_expires(self):
        for _, arg, expected in [
            ("none", (None, None), (None, None, None)),
            ("expires_in only", (3600, None), (3600, 4600, 4600)),
            ("expires_in and expires_at", (3600, 200), (3600, 200, 200)),
            ("expires_in and expires_at float", (3600, 200.42), (3600, 200.42, 200.42)),
            ("expires_in and expires_at str-int", (3600, "200"), (3600, 200, 200)),
            ("expires_in and expires_at str-float", (3600, "200.42"), (3600, 200.42, 200.42)),
            ("expires_in float only", (3600.12, None), (3600, 4600, 4600)),
            ("expires_in float and expires_at", (3600.12, 200), (3600, 200, 200)),
            ("expires_in float and expires_at float", (3600.12, 200.42), (3600, 200.42, 200.42)),
            ("expires_in float and expires_at str-int", (3600.12, "200"), (3600, 200, 200)),
            ("expires_in float and expires_at str-float", (3600.12, "200.42"), (3600, 200.42, 200.42)),
            ("expires_in str only", ("3600", None), (3600, 4600, 4600)),
            ("expires_in str and expires_at", ("3600", 200), (3600, 200, 200)),
            ("expires_in str and expires_at float", ("3600", 200.42), (3600, 200.42, 200.42)),
            ("expires_in str and expires_at str-int", ("3600", "200"), (3600, 200, 200)),
            ("expires_in str and expires_at str-float", ("3600", "200.42"), (3600, 200.42, 200.42)),
        ]:
            params = {"expires_in": arg[0], "expires_at": arg[1]}
            assert parse_expires(params) == expected
