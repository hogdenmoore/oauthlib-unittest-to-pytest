# MIGRATION: {"stage":"DONE","attempts":10,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import pytest
from oauthlib.oauth2 import RequestValidator


class RequestValidatorTest:
    def test_method_contracts(self):
        v = RequestValidator()
        with pytest.raises(NotImplementedError):
            v.authenticate_client("r")
        with pytest.raises(NotImplementedError):
            v.authenticate_client_id("client_id", "r")
        with pytest.raises(NotImplementedError):
            v.confirm_redirect_uri("client_id", "code", "redirect_uri", "client", "request")
        with pytest.raises(NotImplementedError):
            v.get_default_redirect_uri("client_id", "request")
        with pytest.raises(NotImplementedError):
            v.get_default_scopes("client_id", "request")
        with pytest.raises(NotImplementedError):
            v.get_original_scopes("refresh_token", "request")
        assert not v.is_within_original_scope(["scope"], "refresh_token", "request")
        with pytest.raises(NotImplementedError):
            v.invalidate_authorization_code("client_id", "code", "request")
        with pytest.raises(NotImplementedError):
            v.save_authorization_code("client_id", "code", "request")
        with pytest.raises(NotImplementedError):
            v.save_bearer_token("token", "request")
        with pytest.raises(NotImplementedError):
            v.validate_bearer_token("token", "scopes", "request")
        with pytest.raises(NotImplementedError):
            v.validate_client_id("client_id", "request")
        with pytest.raises(NotImplementedError):
            v.validate_code("client_id", "code", "client", "request")
        with pytest.raises(NotImplementedError):
            v.validate_grant_type("client_id", "grant_type", "client", "request")
        with pytest.raises(NotImplementedError):
            v.validate_redirect_uri("client_id", "redirect_uri", "request")
        with pytest.raises(NotImplementedError):
            v.validate_refresh_token("refresh_token", "client", "request")
        with pytest.raises(NotImplementedError):
            v.validate_response_type("client_id", "response_type", "client", "request")
        with pytest.raises(NotImplementedError):
            v.validate_scopes("client_id", "scopes", "client", "request")
        with pytest.raises(NotImplementedError):
            v.validate_user("username", "password", "client", "request")
        assert v.client_authentication_required("r")
        # The base implementation expects a request argument; pass None as a placeholder.
        assert not v.is_origin_allowed("client_id", None, "https://example.com")


# Provide a pytest-discoverable class name (starts with "Test").
class TestRequestValidator(RequestValidatorTest):
    pass
