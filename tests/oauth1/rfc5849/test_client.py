# MIGRATION: {"stage":"DONE","attempts":11,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from oauthlib.common import Request
from oauthlib.oauth1 import (
    SIGNATURE_HMAC_SHA1,
    SIGNATURE_HMAC_SHA256,
    SIGNATURE_PLAINTEXT,
    SIGNATURE_RSA,
    SIGNATURE_TYPE_BODY,
    SIGNATURE_TYPE_QUERY,
)
from oauthlib.oauth1.rfc5849 import Client


class TestClientRealmTests:
    def test_client_no_realm(self):
        client = Client("client-key")
        _uri, header, _body = client.sign("http://example-uri")
        assert header["Authorization"].startswith("OAuth oauth_nonce=")

    def test_client_realm_sign_with_default_realm(self):
        client = Client("client-key", realm="moo-realm")
        assert client.realm == "moo-realm"
        _uri, header, _body = client.sign("http://example-uri")
        assert header["Authorization"].startswith('OAuth realm="moo-realm",')

    def test_client_realm_sign_with_additional_realm(self):
        client = Client("client-key", realm="moo-realm")
        _uri, header, _body = client.sign("http://example-uri", realm="baa-realm")
        assert header["Authorization"].startswith('OAuth realm="baa-realm",')
        # make sure sign() does not override the default realm
        assert client.realm == "moo-realm"


class TestClientConstructorTests:
    def test_convert_to_unicode_resource_owner(self):
        client = Client("client-key", resource_owner_key=b"owner key")
        assert not isinstance(client.resource_owner_key, bytes)
        assert client.resource_owner_key == "owner key"

    def test_give_explicit_timestamp(self):
        client = Client("client-key", timestamp="1")
        params = dict(client.get_oauth_params(Request("http://example.com")))
        assert params["oauth_timestamp"] == "1"

    def test_give_explicit_nonce(self):
        client = Client("client-key", nonce="1")
        params = dict(client.get_oauth_params(Request("http://example.com")))
        assert params["oauth_nonce"] == "1"

    def test_decoding(self):
        client = Client("client_key", decoding="utf-8")
        uri, headers, body = client.sign(
            "http://a.b/path?query",
            http_method="POST",
            body="a=b",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert isinstance(uri, bytes)
        assert isinstance(body, bytes)
        for k, v in headers.items():
            assert isinstance(k, bytes)
            assert isinstance(v, bytes)

    def test_hmac_sha1(self):
        client = Client("client_key")
        # instance is using the correct signer method
        assert Client.SIGNATURE_METHODS[SIGNATURE_HMAC_SHA1] == client.SIGNATURE_METHODS[client.signature_method]

    def test_hmac_sha256(self):
        client = Client("client_key", signature_method=SIGNATURE_HMAC_SHA256)
        # instance is using the correct signer method
        assert Client.SIGNATURE_METHODS[SIGNATURE_HMAC_SHA256] == client.SIGNATURE_METHODS[client.signature_method]

    def test_rsa(self):
        client = Client("client_key", signature_method=SIGNATURE_RSA)
        # instance is using the correct signer method
        assert Client.SIGNATURE_METHODS[SIGNATURE_RSA] == client.SIGNATURE_METHODS[client.signature_method]
        # don't need an RSA key to instantiate
        assert client.rsa_key is None

    def test_plaintext_method(self):
        client = Client(
            "client_key",
            signature_method=SIGNATURE_PLAINTEXT,
            timestamp="1234567890",
            nonce="abc",
            client_secret="foo",
            resource_owner_secret="bar",
        )
        _u, h, _b = client.sign("http://example.com")
        correct = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="PLAINTEXT", oauth_consumer_key="client_key", oauth_signature="foo%26bar"'
        assert h["Authorization"] == correct

    def test_invalid_method(self):
        client = Client("client_key", signature_method="invalid")
        with pytest.raises(ValueError, match=r".*"):
            client.sign("http://example.com")

    def test_rsa_no_key(self):
        client = Client("client_key", signature_method=SIGNATURE_RSA)
        with pytest.raises(ValueError, match=r".*"):
            client.sign("http://example.com")

    def test_register_method(self):
        Client.register_signature_method("PIZZA", lambda base_string, client: "PIZZA")
        assert "PIZZA" in Client.SIGNATURE_METHODS
        client = Client(
            "client_key",
            signature_method="PIZZA",
            timestamp="1234567890",
            nonce="abc",
        )
        _u, h, _b = client.sign("http://example.com")
        expected = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="PIZZA", oauth_consumer_key="client_key", oauth_signature="PIZZA"'
        assert h["Authorization"] == expected


class TestSignatureMethodTest:
    def test_hmac_sha1_method(self):
        client = Client("client_key", timestamp="1234567890", nonce="abc")
        _u, h, _b = client.sign("http://example.com")
        correct = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="HMAC-SHA1", oauth_consumer_key="client_key", oauth_signature="hH5BWYVqo7QI4EmPBUUe9owRUUQ%3D"'
        assert h["Authorization"] == correct

    def test_hmac_sha256_method(self):
        client = Client(
            "client_key",
            signature_method=SIGNATURE_HMAC_SHA256,
            timestamp="1234567890",
            nonce="abc",
        )
        _u, h, _b = client.sign("http://example.com")
        correct = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="HMAC-SHA256", oauth_consumer_key="client_key", oauth_signature="JzgJWBxX664OiMW3WE4MEjtYwOjI%2FpaUWHqtdHe68Es%3D"'
        assert h["Authorization"] == correct

    def test_rsa_method(self):
        private_key = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIICXgIBAAKBgQDk1/bxyS8Q8jiheHeYYp/4rEKJopeQRRKKpZI4s5i+UPwVpupG\n"
            "AlwXWfzXwSMaKPAoKJNdu7tqKRniqst5uoHXw98gj0x7zamu0Ck1LtQ4c7pFMVah\n"
            "5IYGhBi2E9ycNS329W27nJPWNCbESTu7snVlG8V8mfvGGg3xNjTMO7IdrwIDAQAB\n"
            "AoGBAOQ2KuH8S5+OrsL4K+wfjoCi6MfxCUyqVU9GxocdM1m30WyWRFMEz2nKJ8fR\n"
            "p3vTD4w8yplTOhcoXdQZl0kRoaDzrcYkm2VvJtQRrX7dKFT8dR8D/Tr7dNQLOXfC\n"
            "DY6xveQczE7qt7Vk7lp4FqmxBsaaEuokt78pOOjywZoInjZhAkEA9wz3zoZNT0/i\n"
            "rf6qv2qTIeieUB035N3dyw6f1BGSWYaXSuerDCD/J1qZbAPKKhyHZbVawFt3UMhe\n"
            "542UftBaxQJBAO0iJy1I8GQjGnS7B3yvyH3CcLYGy296+XO/2xKp/d/ty1OIeovx\n"
            "C60pLNwuFNF3z9d2GVQAdoQ89hUkOtjZLeMCQQD0JO6oPHUeUjYT+T7ImAv7UKVT\n"
            "Suy30sKjLzqoGw1kR+wv7C5PeDRvscs4wa4CW9s6mjSrMDkDrmCLuJDtmf55AkEA\n"
            "kmaMg2PNrjUR51F0zOEFycaaqXbGcFwe1/xx9zLmHzMDXd4bsnwt9kk+fe0hQzVS\n"
            "JzatanQit3+feev1PN3QewJAWv4RZeavEUhKv+kLe95Yd0su7lTLVduVgh4v5yLT\n"
            "Ga6FHdjGPcfajt+nrpB1n8UQBEH9ZxniokR/IPv dMlxqXA==\n"
            "-----END RSA PRIVATE KEY-----"
        )
        client = Client(
            "client_key",
            signature_method=SIGNATURE_RSA,
            rsa_key=private_key,
            timestamp="1234567890",
            nonce="abc",
        )
        _u, h, _b = client.sign("http://example.com")
        correct = (
            'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", '
            'oauth_version="1.0", oauth_signature_method="RSA-SHA1", '
            'oauth_consumer_key="client_key", '
            'oauth_signature="ktvzkUhtrIawBcq21DRJrAyysTc3E1Zq5GdGu8EzHOtbeaCmOBDLGHA'
            "cqlm92mj7xp5E1Z6i2vbExPimYAJL7FzkLnkRE5YEJR4rNtIgAf1OZbYsIUmmBO%2BCLuS"
            'tuu5Lg3tAluwC7XkkgoXCBaRKT1mUXzPHJILzZ8iFOvS6w5E%3D"'
        )
        assert h["Authorization"] == correct

    def test_plaintext_method(self):
        client = Client(
            "client_key",
            signature_method=SIGNATURE_PLAINTEXT,
            timestamp="1234567890",
            nonce="abc",
            client_secret="foo",
            resource_owner_secret="bar",
        )
        _u, h, _b = client.sign("http://example.com")
        correct = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="PLAINTEXT", oauth_consumer_key="client_key", oauth_signature="foo%26bar"'
        assert h["Authorization"] == correct

    def test_invalid_method(self):
        client = Client("client_key", signature_method="invalid")
        with pytest.raises(ValueError, match=r".*"):
            client.sign("http://example.com")

    def test_rsa_no_key(self):
        client = Client("client_key", signature_method=SIGNATURE_RSA)
        with pytest.raises(ValueError, match=r".*"):
            client.sign("http://example.com")

    def test_register_method(self):
        Client.register_signature_method("PIZZA", lambda base_string, client: "PIZZA")
        assert "PIZZA" in Client.SIGNATURE_METHODS
        client = Client(
            "client_key",
            signature_method="PIZZA",
            timestamp="1234567890",
            nonce="abc",
        )
        _u, h, _b = client.sign("http://example.com")
        expected = 'OAuth oauth_nonce="abc", oauth_timestamp="1234567890", oauth_version="1.0", oauth_signature_method="PIZZA", oauth_consumer_key="client_key", oauth_signature="PIZZA"'
        assert h["Authorization"] == expected


class TestSignatureTypeTest:
    def test_params_in_body(self):
        client = Client(
            "client_key",
            signature_type=SIGNATURE_TYPE_BODY,
            timestamp="1378988215",
            nonce="14205877133089081931378988215",
        )
        _, h, b = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="a=b",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert h["Content-Type"] == "application/x-www-form-urlencoded"
        correct = "a=b&oauth_nonce=14205877133089081931378988215&oauth_timestamp=1378988215&oauth_version=1.0&oauth_signature_method=HMAC-SHA1&oauth_consumer_key=client_key&oauth_signature=2JAQomgbShqoscqKWBiYQZwWq94%3D"
        assert b == correct

    def test_params_in_query(self):
        client = Client(
            "client_key",
            signature_type=SIGNATURE_TYPE_QUERY,
            timestamp="1378988215",
            nonce="14205877133089081931378988215",
        )
        u, _, _ = client.sign("http://i.b/path", http_method="POST")
        correct = "http://i.b/path?oauth_nonce=14205877133089081931378988215&oauth_timestamp=1378988215&oauth_version=1.0&oauth_signature_method=HMAC-SHA1&oauth_consumer_key=client_key&oauth_signature=08G5Snvw%2BgDAzBF%2BCmT5KqlrPKo%3D"
        assert u == correct

    def test_invalid_signature_type(self):
        client = Client("client_key", signature_type="invalid")
        with pytest.raises(ValueError, match=r".*"):
            client.sign("http://i.b/path")


class TestSigningTest:
    def test_case_insensitive_headers(self):
        client = Client("client_key")
        # Uppercase
        _, h, _ = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert h["Content-Type"] == "application/x-www-form-urlencoded"

        # Lowercase
        _, h, _ = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert h["content-type"] == "application/x-www-form-urlencoded"

        # Capitalized
        _, h, _ = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="",
            headers={"Content-type": "application/x-www-form-urlencoded"},
        )
        assert h["Content-type"] == "application/x-www-form-urlencoded"

        # Random
        _, h, _ = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="",
            headers={"conTent-tYpe": "application/x-www-form-urlencoded"},
        )
        assert h["conTent-tYpe"] == "application/x-www-form-urlencoded"

    def test_sign_no_body(self):
        client = Client("client_key", decoding="utf-8")
        with pytest.raises(ValueError, match=r".*"):
            client.sign(
                "http://i.b/path",
                http_method="POST",
                body=None,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

    def test_sign_body(self):
        client = Client("client_key")
        _, h, _b = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert h["Content-Type"] == "application/x-www-form-urlencoded"

    def test_sign_get_with_body(self):
        client = Client("client_key")
        for method in ("GET", "HEAD"):
            with pytest.raises(ValueError, match=r".*"):
                client.sign(
                    "http://a.b/path?query",
                    http_method=method,
                    body="a=b",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

    def test_sign_unicode(self):
        client = Client("client_key", nonce="abc", timestamp="abc")
        _, h, b = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="status=%E5%95%A6%E5%95%A6",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert b == "status=%E5%95%A6%E5%95%A6"
        assert 'oauth_signature="yrtSqp88m%2Fc5UDaucI8BXK4oEtk%3D"' in h["Authorization"]
        _, h, b = client.sign(
            "http://i.b/path",
            http_method="POST",
            body="status=%C3%A6%C3%A5%C3%B8",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert b == "status=%C3%A6%C3%A5%C3%B8"
        assert 'oauth_signature="oG5t3Eg%2FXO5FfQgUUlTtUeeZzvk%3D"' in h["Authorization"]
