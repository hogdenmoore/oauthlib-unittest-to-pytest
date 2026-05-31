# MIGRATION: {"stage":"DONE","attempts":4,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from oauthlib.openid import RequestValidator


class RequestValidatorTest:
    def test_method_contracts(self):
        v = RequestValidator()
        with pytest.raises(NotImplementedError):
            v.get_authorization_code_scopes("client_id", "code", "redirect_uri", "request")
        with pytest.raises(NotImplementedError):
            v.get_jwt_bearer_token("token", "token_handler", "request")
        with pytest.raises(NotImplementedError):
            v.finalize_id_token("id_token", "token", "token_handler", "request")
        with pytest.raises(NotImplementedError):
            v.validate_jwt_bearer_token("token", "scopes", "request")
        with pytest.raises(NotImplementedError):
            v.validate_id_token("token", "scopes", "request")
        with pytest.raises(NotImplementedError):
            v.validate_silent_authorization("request")
        with pytest.raises(NotImplementedError):
            v.validate_silent_login("request")
        with pytest.raises(NotImplementedError):
            v.validate_user_match("id_token_hint", "scopes", "claims", "request")


# Pytest only discovers classes whose names start with "Test".
# Subclass the original class to retain the original structure while
# making the tests discoverable.
class TestRequestValidator(RequestValidatorTest):
    """Pytest collection wrapper for RequestValidatorTest."""
