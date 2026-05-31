# MIGRATION: {"stage":"DONE","attempts":18,"tier":0,"model":"openai/gpt-oss-120b"}
import json
from unittest import mock

import pytest

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749.tokens import BearerToken
from oauthlib.openid.connect.core.grant_types import RefreshTokenGrant

# Import the original OAuth2 test class under the expected name.
from tests.oauth2.rfc6749.grant_types.test_refresh_token import (
    TestRefreshTokenGrant as RefreshTokenGrantTest,
)


def get_id_token_mock(token, token_handler, request):
    return "MOCKED_TOKEN"


class OpenIDRefreshTokenInterferenceTest(RefreshTokenGrantTest):
    """Test that OpenID doesn't interfere with normal OAuth 2 flows."""

    __test__ = True

    def setup_method(self):
        super().setup_method()
        # Replace the OAuth2 RefreshTokenGrant with the OpenID version.
        self.auth = RefreshTokenGrant(request_validator=self.mock_validator)


class TestOpenIDRefreshTokenInterference(OpenIDRefreshTokenInterferenceTest):
    """Wrapper class to ensure pytest collects the inherited tests."""


class TestOpenIDRefreshToken:
    def setup_method(self):
        self.request = Request("http://a.b/path")
        self.request.grant_type = "refresh_token"
        self.request.refresh_token = "lsdkfhj230"
        self.request.scope = ("hello", "openid")
        self.mock_validator = mock.MagicMock()
        self.mock_validator.authenticate_client.side_effect = self.set_client
        self.mock_validator.get_id_token.side_effect = get_id_token_mock
        self.auth = RefreshTokenGrant(request_validator=self.mock_validator)

    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = "mocked"
        return True

    def test_refresh_id_token(self):
        self.mock_validator.get_original_scopes.return_value = ["hello", "openid"]
        bearer = BearerToken(self.mock_validator)

        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)

        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "id_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert token["scope"] == "hello openid"
        self.mock_validator.refresh_id_token.assert_called_once_with(self.request)

    def test_refresh_id_token_false(self):
        self.mock_validator.refresh_id_token.return_value = False
        self.mock_validator.get_original_scopes.return_value = ["hello", "openid"]
        bearer = BearerToken(self.mock_validator)

        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)

        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert token["scope"] == "hello openid"
        assert "id_token" not in token
        self.mock_validator.refresh_id_token.assert_called_once_with(self.request)

    def test_refresh_token_without_openid_scope(self):
        self.request.scope = "hello"
        bearer = BearerToken(self.mock_validator)

        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)

        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert "id_token" not in token
        assert token["scope"] == "hello"