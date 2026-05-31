# MIGRATION: {"stage":"DONE","attempts":7,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json

import pytest
from unittest import mock

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749.grant_types import ClientCredentialsGrant
from oauthlib.oauth2.rfc6749.tokens import BearerToken


class TestClientCredentialsGrant:
    def setup_method(self):
        mock_client = mock.MagicMock()
        mock_client.user.return_value = "mocked user"
        self.request = Request("http://a.b/path")
        self.request.grant_type = "client_credentials"
        self.request.client = mock_client
        self.request.scopes = ("mocked", "scopes")
        self.mock_validator = mock.MagicMock()
        self.auth = ClientCredentialsGrant(
            request_validator=self.mock_validator,
        )

    def test_custom_auth_validators_unsupported(self):
        authval1, authval2 = mock.Mock(), mock.Mock()
        expected = "ClientCredentialsGrant does not support authorization validators. Use token validators instead."
        with pytest.raises(ValueError, match=expected):
            ClientCredentialsGrant(self.mock_validator, pre_auth=[authval1])
        with pytest.raises(ValueError, match=expected):
            ClientCredentialsGrant(self.mock_validator, post_auth=[authval2])
        with pytest.raises(AttributeError):
            self.auth.custom_validators.pre_auth.append(authval1)
        with pytest.raises(AttributeError):
            self.auth.custom_validators.pre_auth.append(authval2)

    def test_custom_token_validators(self):
        tknval1, tknval2 = mock.Mock(), mock.Mock()
        self.auth.custom_validators.pre_token.append(tknval1)
        self.auth.custom_validators.post_token.append(tknval2)

        bearer = BearerToken(self.mock_validator)
        self.auth.create_token_response(self.request, bearer)
        assert tknval1.called
        assert tknval2.called

    def test_create_token_response(self):
        bearer = BearerToken(self.mock_validator)
        headers, body, _status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert "Content-Type" in headers
        assert headers["Content-Type"] == "application/json"

    def test_error_response(self):
        bearer = BearerToken(self.mock_validator)
        self.mock_validator.authenticate_client.return_value = False
        headers, body, _status_code = self.auth.create_token_response(self.request, bearer)
        assert self.mock_validator.save_token.call_count == 0
        error_msg = json.loads(body)
        assert "error" in error_msg
        assert error_msg["error"] == "invalid_client"
        assert "Content-Type" in headers
        assert headers["Content-Type"] == "application/json"

    def test_validate_token_response(self):
        # wrong grant type, scope
        pass
