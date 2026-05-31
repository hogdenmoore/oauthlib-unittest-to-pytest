# MIGRATION: {"stage":"DONE","attempts":8,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json
import urllib.parse as urlparse
from collections import Counter
from unittest import mock

from oauthlib.oauth2.rfc6749 import errors
from oauthlib.oauth2.rfc6749.endpoints.authorization import AuthorizationEndpoint
from oauthlib.oauth2.rfc6749.endpoints.token import TokenEndpoint
from oauthlib.oauth2.rfc6749.tokens import BearerToken
from oauthlib.openid.connect.core.grant_types.authorization_code import AuthorizationCodeGrant
from oauthlib.openid.connect.core.grant_types.hybrid import HybridGrant
from oauthlib.openid.connect.core.grant_types.implicit import ImplicitGrant


# Helper functions that replace the custom unittest.TestCase assert methods
def assert_url_equal(a, b, parse_fragment=False):
    """Compare two URLs for equality ignoring order of query parameters
    (and fragment parameters if ``parse_fragment`` is True)."""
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
    """Compare two URL-encoded form bodies ignoring order of parameters."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


class TestAuthorizationEndpoint:
    def setup_method(self):
        self.mock_validator = mock.MagicMock()
        self.mock_validator.get_code_challenge.return_value = None

        auth_code = AuthorizationCodeGrant(request_validator=self.mock_validator)
        auth_code.save_authorization_code = mock.MagicMock()

        implicit = ImplicitGrant(request_validator=self.mock_validator)
        implicit.save_token = mock.MagicMock()

        hybrid = HybridGrant(self.mock_validator)

        response_types = {
            "code": auth_code,
            "token": implicit,
            "id_token": implicit,
            "id_token token": implicit,
            "code token": hybrid,
            "code id_token": hybrid,
            "code token id_token": hybrid,
            "none": auth_code,
        }

        self.expires_in = 1800
        token = BearerToken(self.mock_validator, expires_in=self.expires_in)
        self.endpoint = AuthorizationEndpoint(
            default_response_type="code",
            default_token_type=token,
            response_types=response_types,
        )

    # TODO: Add hybrid grant test

    @mock.patch("oauthlib.common.generate_token", new=lambda: "abc")
    def test_authorization_grant(self):
        uri = "http://i.b/l?response_type=code&client_id=me&scope=all+of+them&state=xyz&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        headers, _body, _status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            "http://back.to/me?code=abc&state=xyz",
        )

    @mock.patch("oauthlib.common.generate_token", new=lambda: "abc")
    def test_implicit_grant(self):
        uri = "http://i.b/l?response_type=token&client_id=me&scope=all+of+them&state=xyz&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        headers, _body, _status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            f"http://back.to/me#access_token=abc&expires_in={self.expires_in}&token_type=Bearer&state=xyz&scope=all+of+them",
            parse_fragment=True,
        )

    def test_none_grant(self):
        uri = "http://i.b/l?response_type=none&client_id=me&scope=all+of+them&state=xyz&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        headers, body, status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            "http://back.to/me?state=xyz",
            parse_fragment=True,
        )
        assert body is None
        assert status_code == 302

        # and without the state parameter
        uri = "http://i.b/l?response_type=none&client_id=me&scope=all+of+them&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        headers, body, status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            "http://back.to/me",
            parse_fragment=True,
        )
        assert body is None
        assert status_code == 302

    def test_missing_type(self):
        uri = "http://i.b/l?client_id=me&scope=all+of+them&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        self.mock_validator.validate_request = mock.MagicMock(side_effect=errors.InvalidRequestError())
        headers, _body, _status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            "http://back.to/me?error=invalid_request&error_description=Missing+response_type+parameter.",
        )

    def test_invalid_type(self):
        uri = "http://i.b/l?response_type=invalid&client_id=me&scope=all+of+them&redirect_uri=http%3A%2F%2Fback.to%2Fme"
        self.mock_validator.validate_request = mock.MagicMock(side_effect=errors.UnsupportedResponseTypeError())
        headers, _body, _status_code = self.endpoint.create_authorization_response(uri, scopes=["all", "of", "them"])
        assert "Location" in headers
        assert_url_equal(
            headers["Location"],
            "http://back.to/me?error=unsupported_response_type",
        )


class TestTokenEndpoint:
    def setup_method(self):
        def set_user(request):
            request.user = mock.MagicMock()
            request.client = mock.MagicMock()
            request.client.client_id = "mocked_client_id"
            return True

        self.mock_validator = mock.MagicMock()
        self.mock_validator.authenticate_client.side_effect = set_user
        self.mock_validator.get_code_challenge.return_value = None

        auth_code = AuthorizationCodeGrant(request_validator=self.mock_validator)
        supported_types = {"authorization_code": auth_code}

        self.expires_in = 1800
        token = BearerToken(self.mock_validator, expires_in=self.expires_in)
        self.endpoint = TokenEndpoint(
            "authorization_code",
            default_token_type=token,
            grant_types=supported_types,
        )

    @mock.patch("oauthlib.common.generate_token", new=lambda: "abc")
    def test_authorization_grant(self):
        body = "grant_type=authorization_code&code=abc&scope=all+of+them"
        _headers, body, _status_code = self.endpoint.create_token_response("", body=body)
        token = {
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "access_token": "abc",
            "refresh_token": "abc",
            "scope": "all of them",
        }
        assert json.loads(body) == token

        body = "grant_type=authorization_code&code=abc"
        _headers, body, _status_code = self.endpoint.create_token_response("", body=body)
        token = {
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "access_token": "abc",
            "refresh_token": "abc",
        }
        assert json.loads(body) == token

        # ignore useless fields
        body = "grant_type=authorization_code&code=abc&state=foobar"
        _headers, body, _status_code = self.endpoint.create_token_response("", body=body)
        assert json.loads(body) == token

    def test_missing_type(self):
        _, body, _ = self.endpoint.create_token_response("", body="")
        token = {"error": "unsupported_grant_type"}
        assert json.loads(body) == token

    def test_invalid_type(self):
        body = "grant_type=invalid"
        _, body, _ = self.endpoint.create_token_response("", body=body)
        token = {"error": "unsupported_grant_type"}
        assert json.loads(body) == token
