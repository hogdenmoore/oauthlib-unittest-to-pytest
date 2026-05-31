# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from oauthlib.oauth2 import (
    FatalClientError,
    OAuth2Error,
    RequestValidator,
    Server,
)
from oauthlib.oauth2.rfc6749 import (
    BaseEndpoint,
    catch_errors_and_unavailability,
)


class TestBaseEndpoint:
    def test_default_config(self):
        endpoint = BaseEndpoint()
        assert not endpoint.catch_errors
        assert endpoint.available
        endpoint.catch_errors = True
        assert endpoint.catch_errors
        endpoint.available = False
        assert not endpoint.available

    def test_error_catching(self):
        validator = RequestValidator()
        server = Server(validator)
        server.catch_errors = True
        _h, b, s = server.create_token_response("https://example.com", body="grant_type=authorization_code&code=abc")
        assert "server_error" in b
        assert s == 500

    def test_unavailability(self):
        validator = RequestValidator()
        server = Server(validator)
        server.available = False
        _h, b, s = server.create_authorization_response("https://example.com")
        assert "temporarily_unavailable" in b
        assert s == 503

    def test_wrapper(self):

        class TestServer(Server):
            @catch_errors_and_unavailability
            def throw_error(self, uri):
                raise ValueError()

            @catch_errors_and_unavailability
            def throw_oauth_error(self, uri):
                raise OAuth2Error()

            @catch_errors_and_unavailability
            def throw_fatal_oauth_error(self, uri):
                raise FatalClientError()

        validator = RequestValidator()
        server = TestServer(validator)

        server.catch_errors = True
        _h, b, s = server.throw_error("a")
        assert "server_error" in b
        assert s == 500

        server.available = False
        _h, b, s = server.throw_error("a")
        assert "temporarily_unavailable" in b
        assert s == 503

        server.available = True
        with pytest.raises(OAuth2Error):
            server.throw_oauth_error("a")
        with pytest.raises(FatalClientError):
            server.throw_fatal_oauth_error("a")
        server.catch_errors = False
        with pytest.raises(OAuth2Error):
            server.throw_oauth_error("a")
        with pytest.raises(FatalClientError):
            server.throw_fatal_oauth_error("a")
