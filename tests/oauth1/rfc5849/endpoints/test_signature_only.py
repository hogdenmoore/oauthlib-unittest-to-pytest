# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
from unittest.mock import ANY, MagicMock

from oauthlib.oauth1 import RequestValidator
from oauthlib.oauth1.rfc5849 import Client
from oauthlib.oauth1.rfc5849.endpoints import SignatureOnlyEndpoint


class TestSignatureOnlyEndpoint:
    def setup_method(self):
        self.validator = MagicMock(wraps=RequestValidator())
        self.validator.check_client_key.return_value = True
        self.validator.allowed_signature_methods = ["HMAC-SHA1"]
        self.validator.get_client_secret.return_value = "bar"
        self.validator.timestamp_lifetime = 600
        self.validator.validate_client_key.return_value = True
        self.validator.validate_timestamp_and_nonce.return_value = True
        self.validator.dummy_client = "dummy"
        self.validator.dummy_secret = "dummy"
        self.endpoint = SignatureOnlyEndpoint(self.validator)
        self.client = Client("foo", client_secret="bar")
        self.uri, self.headers, self.body = self.client.sign("https://i.b/protected_resource")

    def test_missing_parameters(self):
        v, _r = self.endpoint.validate_request(self.uri)
        assert not v

    def test_validate_client_key(self):
        self.validator.validate_client_key.return_value = False
        v, _r = self.endpoint.validate_request(self.uri, headers=self.headers)
        assert not v

    def test_validate_signature(self):
        client = Client("foo")
        _, headers, _ = client.sign(self.uri + "/extra")
        v, _r = self.endpoint.validate_request(self.uri, headers=headers)
        assert not v

    def test_valid_request(self):
        v, _r = self.endpoint.validate_request(self.uri, headers=self.headers)
        assert v
        self.validator.validate_timestamp_and_nonce.assert_called_once_with(self.client.client_key, ANY, ANY, ANY)
