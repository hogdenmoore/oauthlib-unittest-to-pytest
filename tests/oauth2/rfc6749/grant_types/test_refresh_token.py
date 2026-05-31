# MIGRATION: {"stage":"DONE","attempts":6,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json

import pytest
from unittest import mock

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749 import errors
from oauthlib.oauth2.rfc6749.grant_types import RefreshTokenGrant
from oauthlib.oauth2.rfc6749.tokens import BearerToken


class TestRefreshTokenGrant:
    def setup_method(self):
        mock_client = mock.MagicMock()
        mock_client.user.return_value = "mocked user"
        self.request = Request("http://a.b/path")
        self.request.grant_type = "refresh_token"
        self.request.refresh_token = "lsdkfhj230"
        self.request.client_id = "abcdef"
        self.request.client = mock_client
        self.request.scope = "foo"
        self.mock_validator = mock.MagicMock()
        self.auth = RefreshTokenGrant(
            request_validator=self.mock_validator,
        )

    def test_create_token_response(self):
        self.mock_validator.get_original_scopes.return_value = ["foo", "bar"]
        bearer = BearerToken(self.mock_validator)
        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert token["scope"] == "foo"

    def test_custom_auth_validators_unsupported(self):
        authval1, authval2 = mock.Mock(), mock.Mock()
        expected = "RefreshTokenGrant does not support authorization validators. Use token validators instead."
        with pytest.raises(ValueError, match=expected) as caught:
            RefreshTokenGrant(self.mock_validator, pre_auth=[authval1])
        assert caught.value.args[0] == expected
        with pytest.raises(ValueError, match=expected) as caught:
            RefreshTokenGrant(self.mock_validator, post_auth=[authval2])
        assert caught.value.args[0] == expected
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

    def test_create_token_inherit_scope(self):
        self.request.scope = None
        self.mock_validator.get_original_scopes.return_value = ["foo", "bar"]
        bearer = BearerToken(self.mock_validator)
        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert token["scope"] == "foo bar"

    def test_create_token_within_original_scope(self):
        self.mock_validator.get_original_scopes.return_value = ["baz"]
        self.mock_validator.is_within_original_scope.return_value = True
        bearer = BearerToken(self.mock_validator)
        _headers, body, _status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "token_type" in token
        assert "expires_in" in token
        assert token["scope"] == "foo"

    def test_invalid_scope(self):
        self.mock_validator.get_original_scopes.return_value = ["baz"]
        self.mock_validator.is_within_original_scope.return_value = False
        bearer = BearerToken(self.mock_validator)
        _headers, body, status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 0
        assert token["error"] == "invalid_scope"
        assert status_code == 400

    def test_invalid_token(self):
        self.mock_validator.validate_refresh_token.return_value = False
        bearer = BearerToken(self.mock_validator)
        _headers, body, status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 0
        assert token["error"] == "invalid_grant"
        assert status_code == 400

    def test_invalid_client(self):
        self.mock_validator.authenticate_client.return_value = False
        bearer = BearerToken(self.mock_validator)
        _headers, body, status_code = self.auth.create_token_response(self.request, bearer)
        token = json.loads(body)
        assert self.mock_validator.save_token.call_count == 0
        assert token["error"] == "invalid_client"
        assert status_code == 401

    def test_authentication_required(self):
        """
        ensure client_authentication_required() is properly called
        """
        self.mock_validator.authenticate_client.return_value = False
        self.mock_validator.authenticate_client_id.return_value = False
        self.request.code = "waffles"
        with pytest.raises(errors.InvalidClientError):
            self.auth.validate_token_request(self.request)
        self.mock_validator.client_authentication_required.assert_called_once_with(self.request)

    def test_authentication_required_populate_client_id(self):
        """
        Make sure that request.client_id is populated from
        request.client.client_id if None.
        """
        self.mock_validator.client_authentication_required.return_value = True
        self.mock_validator.authenticate_client.return_value = True
        self.request.client_id = None
        self.request.client.client_id = "foobar"
        self.auth.validate_token_request(self.request)
        self.request.client_id = "foobar"

    def test_invalid_grant_type(self):
        self.request.grant_type = "wrong_type"
        with pytest.raises(errors.UnsupportedGrantTypeError):
            self.auth.validate_token_request(self.request)

    def test_authenticate_client_id(self):
        self.mock_validator.client_authentication_required.return_value = False
        self.request.refresh_token = mock.MagicMock()
        self.mock_validator.authenticate_client_id.return_value = False
        with pytest.raises(errors.InvalidClientError):
            self.auth.validate_token_request(self.request)

    def test_invalid_refresh_token(self):
        # invalid refresh token
        self.mock_validator.authenticate_client_id.return_value = True
        self.mock_validator.validate_refresh_token.return_value = False
        with pytest.raises(errors.InvalidGrantError):
            self.auth.validate_token_request(self.request)
        # no token provided
        del self.request.refresh_token
        with pytest.raises(errors.InvalidRequestError):
            self.auth.validate_token_request(self.request)

    def test_invalid_scope_original_scopes_empty(self):
        self.mock_validator.validate_refresh_token.return_value = True
        self.mock_validator.is_within_original_scope.return_value = False
        with pytest.raises(errors.InvalidScopeError):
            self.auth.validate_token_request(self.request)

    def test_valid_token_request(self):
        self.request.scope = "foo bar"
        self.mock_validator.get_original_scopes = mock.Mock()
        self.mock_validator.get_original_scopes.return_value = "foo bar baz"
        self.auth.validate_token_request(self.request)
        assert self.request.scopes == self.request.scope.split()
        # all ok but without request.scope
        del self.request.scope
        self.auth.validate_token_request(self.request)
        assert self.request.scopes == ["foo", "bar", "baz"]

    # CORS

    def test_create_cors_headers(self):
        bearer = BearerToken(self.mock_validator)
        self.request.headers["origin"] = "https://foo.bar"
        self.mock_validator.is_origin_allowed.return_value = True

        headers = self.auth.create_token_response(self.request, bearer)[0]
        assert headers["Access-Control-Allow-Origin"] == "https://foo.bar"
        self.mock_validator.is_origin_allowed.assert_called_once_with("abcdef", "https://foo.bar", self.request)

    def test_create_cors_headers_no_origin(self):
        bearer = BearerToken(self.mock_validator)
        headers = self.auth.create_token_response(self.request, bearer)[0]
        assert "Access-Control-Allow-Origin" not in headers
        self.mock_validator.is_origin_allowed.assert_not_called()

    def test_create_cors_headers_insecure_origin(self):
        bearer = BearerToken(self.mock_validator)
        self.request.headers["origin"] = "http://foo.bar"

        headers = self.auth.create_token_response(self.request, bearer)[0]
        assert "Access-Control-Allow-Origin" not in headers
        self.mock_validator.is_origin_allowed.assert_not_called()

    def test_create_cors_headers_invalid_origin(self):
        bearer = BearerToken(self.mock_validator)
        self.request.headers["origin"] = "https://foo.bar"
        self.mock_validator.is_origin_allowed.return_value = False

        headers = self.auth.create_token_response(self.request, bearer)[0]
        assert "Access-Control-Allow-Origin" not in headers
        self.mock_validator.is_origin_allowed.assert_called_once_with("abcdef", "https://foo.bar", self.request)
