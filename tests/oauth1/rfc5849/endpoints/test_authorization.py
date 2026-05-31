# MIGRATION: {"stage":"DONE","attempts":3,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from unittest.mock import MagicMock

from oauthlib.oauth1 import RequestValidator
from oauthlib.oauth1.rfc5849 import errors
from oauthlib.oauth1.rfc5849.endpoints import AuthorizationEndpoint


class TestAuthorizationEndpoint:
    def setup_method(self, method):
        self.validator = MagicMock(wraps=RequestValidator())
        self.validator.verify_request_token.return_value = True
        self.validator.verify_realms.return_value = True
        self.validator.get_realms.return_value = ["test"]
        self.validator.save_verifier = MagicMock()
        self.endpoint = AuthorizationEndpoint(self.validator)
        self.uri = "https://i.b/authorize?oauth_token=foo"

    def test_get_realms_and_credentials(self):
        realms, _credentials = self.endpoint.get_realms_and_credentials(self.uri)
        assert realms == ["test"]

    def test_verify_token(self):
        self.validator.verify_request_token.return_value = False
        with pytest.raises(errors.InvalidClientError):
            self.endpoint.get_realms_and_credentials(self.uri)
        with pytest.raises(errors.InvalidClientError):
            self.endpoint.create_authorization_response(self.uri)

    def test_verify_realms(self):
        self.validator.verify_realms.return_value = False
        with pytest.raises(errors.InvalidRequestError):
            self.endpoint.create_authorization_response(self.uri, realms=["bar"])

    def test_create_authorization_response(self):
        self.validator.get_redirect_uri.return_value = "https://c.b/cb"
        h, _b, s = self.endpoint.create_authorization_response(self.uri)
        assert s == 302
        assert "Location" in h
        location = h["Location"]
        assert location.startswith("https://c.b/cb")
        assert "oauth_verifier" in location

    def test_create_authorization_response_oob(self):
        self.validator.get_redirect_uri.return_value = "oob"
        h, b, s = self.endpoint.create_authorization_response(self.uri)
        assert s == 200
        assert "Location" not in h
        assert "oauth_verifier" in b
        assert "oauth_token" in b
