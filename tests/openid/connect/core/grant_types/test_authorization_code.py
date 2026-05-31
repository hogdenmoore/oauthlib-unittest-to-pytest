# MIGRATION: {"stage":"DONE","attempts":12,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json
import urllib.parse as urlparse
from collections import Counter
from unittest import mock

import pytest

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749.errors import (
    ConsentRequired,
    InvalidRequestError,
    LoginRequired,
)
from oauthlib.oauth2.rfc6749.tokens import BearerToken
from oauthlib.openid.connect.core.grant_types.authorization_code import (
    AuthorizationCodeGrant,
)

# Import the migrated OAuth2 test class under the expected name.
from tests.oauth2.rfc6749.grant_types.test_authorization_code import (
    TestAuthorizationCodeGrant as AuthorizationCodeGrantTest,
)


def assert_url_equal(a, b, parse_fragment=False):
    """
    URL comparison where query param order is insignificant.
    """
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


def get_id_token_mock(token, token_handler, request):
    return "MOCKED_TOKEN"


class OpenIDAuthCodeInterferenceTest(AuthorizationCodeGrantTest):
    """Test that OpenID don't interfere with normal OAuth 2 flows."""

    __test__ = True

    def setup_method(self):
        super().setup_method()
        self.auth = AuthorizationCodeGrant(request_validator=self.mock_validator)


class OpenIDAuthCodeTest:
    __test__ = True

    def setup_method(self, method):
        self.request = Request("http://a.b/path")
        self.request.scopes = ("hello", "openid")
        self.request.expires_in = 1800
        self.request.client_id = "abcdef"
        self.request.code = "1234"
        self.request.response_type = "code"
        self.request.grant_type = "authorization_code"
        self.request.redirect_uri = "https://a.b/cb"
        self.request.state = "abc"
        self.request.nonce = None

        self.mock_validator = mock.MagicMock()
        self.mock_validator.authenticate_client.side_effect = self.set_client
        self.mock_validator.get_code_challenge.return_value = None
        self.mock_validator.get_id_token.side_effect = get_id_token_mock
        self.auth = AuthorizationCodeGrant(request_validator=self.mock_validator)

        self.url_query = "https://a.b/cb?code=abc&state=abc"
        self.url_fragment = "https://a.b/cb#code=abc&state=abc"

    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = "mocked"
        return True

    @mock.patch("oauthlib.common.generate_token")
    def test_authorization(self, generate_token):
        _scope, _info = self.auth.validate_authorization_request(self.request)

        generate_token.return_value = "abc"
        bearer = BearerToken(self.mock_validator)
        self.request.response_mode = "query"
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], self.url_query)
        assert b is None
        assert s == 302

        self.request.response_mode = "fragment"
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], self.url_fragment, parse_fragment=True)
        assert b is None
        assert s == 302

    @mock.patch("oauthlib.common.generate_token")
    def test_no_prompt_authorization(self, generate_token):
        generate_token.return_value = "abc"
        self.request.prompt = "none"

        bearer = BearerToken(self.mock_validator)

        self.request.response_mode = "query"
        self.request.id_token_hint = "me@email.com"
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], self.url_query)
        assert b is None
        assert s == 302

        # Test alternative response modes
        self.request.response_mode = "fragment"
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], self.url_fragment, parse_fragment=True)

        # Ensure silent authentication and authorization is done
        self.mock_validator.validate_silent_login.return_value = False
        self.mock_validator.validate_silent_authorization.return_value = True
        with pytest.raises(LoginRequired):
            self.auth.validate_authorization_request(self.request)
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=login_required" in h["Location"]

        self.mock_validator.validate_silent_login.return_value = True
        self.mock_validator.validate_silent_authorization.return_value = False
        with pytest.raises(ConsentRequired):
            self.auth.validate_authorization_request(self.request)
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=consent_required" in h["Location"]

        # ID token hint must match logged in user
        self.mock_validator.validate_silent_authorization.return_value = True
        self.mock_validator.validate_user_match.return_value = False
        with pytest.raises(LoginRequired):
            self.auth.validate_authorization_request(self.request)
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=login_required" in h["Location"]

    def test_none_multi_prompt(self):
        bearer = BearerToken(self.mock_validator)

        self.request.prompt = "none login"
        with pytest.raises(InvalidRequestError):
            self.auth.validate_authorization_request(self.request)
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=invalid_request" in h["Location"]

        self.request.prompt = "none consent"
        with pytest.raises(InvalidRequestError):
            self.auth.validate_authorization_request(self.request)
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=invalid_request" in h["Location"]

        self.request.prompt = "none select_account"
        with pytest.raises(InvalidRequestError):
            self.auth.validate_authorization_request(self.request)
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=invalid_request" in h["Location"]

        self.request.prompt = "consent none login"
        with pytest.raises(InvalidRequestError):
            self.auth.validate_authorization_request(self.request)
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert "error=invalid_request" in h["Location"]

    def set_scopes(self, client_id, code, client, request):
        request.scopes = self.request.scopes
        request.user = "bob"
        return True

    def test_create_token_response(self):
        self.request.response_type = None
        self.mock_validator.validate_code.side_effect = self.set_scopes

        bearer = BearerToken(self.mock_validator)

        _h, token, _s = self.auth.create_token_response(self.request, bearer)
        token = json.loads(token)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "expires_in" in token
        assert "scope" in token
        assert "id_token" in token
        assert "openid" in token["scope"]

        self.mock_validator.reset_mock()

        self.request.scopes = ("hello", "world")
        _h, token, _s = self.auth.create_token_response(self.request, bearer)
        token = json.loads(token)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "expires_in" in token
        assert "scope" in token
        assert "id_token" not in token
        assert "openid" not in token["scope"]

    @mock.patch("oauthlib.common.generate_token")
    def test_optional_nonce(self, generate_token):
        generate_token.return_value = "abc"
        self.request.nonce = "xyz"
        _scope, _info = self.auth.validate_authorization_request(self.request)

        bearer = BearerToken(self.mock_validator)
        self.request.response_mode = "query"
        h, b, s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], self.url_query)
        assert b is None
        assert s == 302


# Pytest only recognises classes whose name starts with "Test". The above
# classes are marked with ``__test__ = True`` to force collection, but to be
# absolutely safe and to ensure that all inherited test methods are executed,
# we provide thin wrappers with proper ``Test`` prefixes.
class TestOpenIDAuthCodeInterference(OpenIDAuthCodeInterferenceTest):
    pass


class TestOpenIDAuthCode(OpenIDAuthCodeTest):
    pass
