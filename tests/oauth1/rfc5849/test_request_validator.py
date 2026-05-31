# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import pytest

from oauthlib.oauth1 import RequestValidator


class TestRequestValidator:
    def test_not_implemented(self):
        v = RequestValidator()
        with pytest.raises(NotImplementedError):
            v.get_client_secret(None, None)
        with pytest.raises(NotImplementedError):
            v.get_request_token_secret(None, None, None)
        with pytest.raises(NotImplementedError):
            v.get_access_token_secret(None, None, None)
        with pytest.raises(NotImplementedError):
            _ = v.dummy_client
        with pytest.raises(NotImplementedError):
            _ = v.dummy_request_token
        with pytest.raises(NotImplementedError):
            _ = v.dummy_access_token
        with pytest.raises(NotImplementedError):
            v.get_rsa_key(None, None)
        with pytest.raises(NotImplementedError):
            v.get_default_realms(None, None)
        with pytest.raises(NotImplementedError):
            v.get_realms(None, None)
        with pytest.raises(NotImplementedError):
            v.get_redirect_uri(None, None)
        with pytest.raises(NotImplementedError):
            v.validate_client_key(None, None)
        with pytest.raises(NotImplementedError):
            v.validate_access_token(None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_request_token(None, None, None)
        with pytest.raises(NotImplementedError):
            v.verify_request_token(None, None)
        with pytest.raises(NotImplementedError):
            v.verify_realms(None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_timestamp_and_nonce(None, None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_redirect_uri(None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_realms(None, None, None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_requested_realms(None, None, None)
        with pytest.raises(NotImplementedError):
            v.validate_verifier(None, None, None, None)
        with pytest.raises(NotImplementedError):
            v.save_access_token(None, None)
        with pytest.raises(NotImplementedError):
            v.save_request_token(None, None)
        with pytest.raises(NotImplementedError):
            v.save_verifier(None, None, None)

    def test_check_length(self):
        v = RequestValidator()

        for method in (
            v.check_client_key,
            v.check_request_token,
            v.check_access_token,
            v.check_nonce,
            v.check_verifier,
        ):
            for not_valid in (
                "tooshort",
                "invalid?characters!",
                "thisclientkeyisalittlebittoolong",
            ):
                assert not method(not_valid)
            for valid in ("itsjustaboutlongenough",):
                assert method(valid)

    def test_check_realms(self):
        v = RequestValidator()
        assert not v.check_realms(["foo"])

        class FooRealmValidator(RequestValidator):
            @property
            def realms(self):
                return ["foo"]

        v = FooRealmValidator()
        assert v.check_realms(["foo"])
