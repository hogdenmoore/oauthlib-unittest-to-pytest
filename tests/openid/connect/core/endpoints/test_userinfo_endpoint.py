# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json
import pytest
from unittest import mock

from oauthlib.oauth2.rfc6749 import errors
from oauthlib.openid import RequestValidator, UserInfoEndpoint


def set_scopes_valid(token, scopes, request):
    request.scopes = ["openid", "bar"]
    return True


class TestUserInfoEndpoint:
    def setup_method(self):
        self.claims = {"sub": "john", "fruit": "banana"}
        # Can't use MagicMock/wraps below.
        # Triggers error when endpoint copies to self.bearer.request_validator
        self.validator = RequestValidator()
        self.validator.validate_bearer_token = mock.Mock()
        self.validator.validate_bearer_token.side_effect = set_scopes_valid
        self.validator.get_userinfo_claims = mock.Mock()
        self.validator.get_userinfo_claims.return_value = self.claims
        self.endpoint = UserInfoEndpoint(self.validator)

        self.uri = "should_not_matter"
        self.headers = {"Authorization": "Bearer eyJxx"}

    def test_userinfo_no_auth(self):
        self.endpoint.create_userinfo_response(self.uri)

    def test_userinfo_wrong_auth(self):
        self.headers["Authorization"] = "Basic foifoifoi"
        self.endpoint.create_userinfo_response(self.uri, headers=self.headers)

    def test_userinfo_token_expired(self):
        self.validator.validate_bearer_token.return_value = False
        self.endpoint.create_userinfo_response(self.uri, headers=self.headers)

    def test_userinfo_token_no_openid_scope(self):
        def set_scopes_invalid(token, scopes, request):
            request.scopes = ["foo", "bar"]
            return True

        self.validator.validate_bearer_token.side_effect = set_scopes_invalid
        with pytest.raises(errors.InsufficientScopeError):
            self.endpoint.create_userinfo_response(self.uri)

    def test_userinfo_json_response(self):
        h, b, s = self.endpoint.create_userinfo_response(self.uri)
        assert s == 200
        body_json = json.loads(b)
        assert self.claims == body_json
        assert h["Content-Type"] == "application/json"

    def test_userinfo_jwt_response(self):
        self.validator.get_userinfo_claims.return_value = "eyJzzzzz"
        h, b, s = self.endpoint.create_userinfo_response(self.uri)
        assert s == 200
        assert b == "eyJzzzzz"
        assert h["Content-Type"] == "application/jwt"
