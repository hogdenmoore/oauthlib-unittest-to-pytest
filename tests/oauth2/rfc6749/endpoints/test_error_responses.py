# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
"""Ensure the correct error responses are returned for all defined error types."""

import json

import pytest
from unittest import mock

from oauthlib.common import urlencode
from oauthlib.oauth2 import (
    BackendApplicationServer,
    LegacyApplicationServer,
    MobileApplicationServer,
    RequestValidator,
    WebApplicationServer,
)
from oauthlib.oauth2.rfc6749 import errors


class TestErrorResponse:
    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = "mocked"
        return True

    def setup_method(self):
        self.validator = mock.MagicMock(spec=RequestValidator)
        self.validator.get_default_redirect_uri.return_value = None
        self.validator.get_code_challenge.return_value = None
        self.web = WebApplicationServer(self.validator)
        self.mobile = MobileApplicationServer(self.validator)
        self.legacy = LegacyApplicationServer(self.validator)
        self.backend = BackendApplicationServer(self.validator)

    def test_invalid_redirect_uri(self):
        uri = "https://example.com/authorize?response_type={0}&client_id=foo&redirect_uri=wrong"

        # Authorization code grant
        with pytest.raises(errors.InvalidRedirectURIError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.InvalidRedirectURIError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.InvalidRedirectURIError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.InvalidRedirectURIError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_invalid_default_redirect_uri(self):
        uri = "https://example.com/authorize?response_type={0}&client_id=foo"
        self.validator.get_default_redirect_uri.return_value = "wrong"

        # Authorization code grant
        with pytest.raises(errors.InvalidRedirectURIError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.InvalidRedirectURIError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.InvalidRedirectURIError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.InvalidRedirectURIError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_missing_redirect_uri(self):
        uri = "https://example.com/authorize?response_type={0}&client_id=foo"

        # Authorization code grant
        with pytest.raises(errors.MissingRedirectURIError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.MissingRedirectURIError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.MissingRedirectURIError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.MissingRedirectURIError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_mismatching_redirect_uri(self):
        uri = "https://example.com/authorize?response_type={0}&client_id=foo&redirect_uri=https%3A%2F%2Fi.b%2Fback"

        # Authorization code grant
        self.validator.validate_redirect_uri.return_value = False
        with pytest.raises(errors.MismatchingRedirectURIError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.MismatchingRedirectURIError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.MismatchingRedirectURIError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.MismatchingRedirectURIError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_missing_client_id(self):
        uri = "https://example.com/authorize?response_type={0}&redirect_uri=https%3A%2F%2Fi.b%2Fback"

        # Authorization code grant
        self.validator.validate_redirect_uri.return_value = False
        with pytest.raises(errors.MissingClientIdError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.MissingClientIdError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.MissingClientIdError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.MissingClientIdError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_invalid_client_id(self):
        uri = "https://example.com/authorize?response_type={0}&client_id=foo&redirect_uri=https%3A%2F%2Fi.b%2Fback"

        # Authorization code grant
        self.validator.validate_client_id.return_value = False
        with pytest.raises(errors.InvalidClientIdError):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.InvalidClientIdError):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.InvalidClientIdError):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.InvalidClientIdError):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_empty_parameter(self):
        uri = "https://example.com/authorize?client_id=foo&redirect_uri=https%3A%2F%2Fi.b%2Fback&response_type=code&"

        # Authorization code grant
        with pytest.raises(errors.InvalidRequestFatalError):
            self.web.validate_authorization_request(uri)

        # Implicit grant
        with pytest.raises(errors.InvalidRequestFatalError):
            self.mobile.validate_authorization_request(uri)

    def test_invalid_request(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        token_uri = "https://i.b/token"

        invalid_bodies = ["grant_type=authorization_code&client_id=nope&client_id=nope&code=foo"]
        for body in invalid_bodies:
            _, body, _ = self.web.create_token_response(token_uri, body=body)
            assert json.loads(body)["error"] == "invalid_request"

        # Password credentials grant
        invalid_bodies = [
            "grant_type=password&username=foo&username=bar&password=baz",
            "grant_type=password&password=baz",
            "grant_type=password&username=foo",
        ]
        self.validator.authenticate_client.side_effect = self.set_client
        for body in invalid_bodies:
            _, body, _ = self.legacy.create_token_response(token_uri, body=body)
            assert json.loads(body)["error"] == "invalid_request"

        # Client credentials grant
        invalid_bodies = ["grant_type=client_credentials&scope=foo&scope=bar"]
        for body in invalid_bodies:
            _, body, _ = self.backend.create_token_response(token_uri, body=body)
            assert json.loads(body)["error"] == "invalid_request"

    def test_invalid_request_duplicate_params(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        uri = "https://i.b/auth?client_id=foo&client_id=bar&response_type={0}"
        description = "Duplicate client_id parameter."

        # Authorization code
        with pytest.raises(errors.InvalidRequestFatalError, match=description):
            self.web.validate_authorization_request(uri.format("code"))
        with pytest.raises(errors.InvalidRequestFatalError, match=description):
            self.web.create_authorization_response(uri.format("code"), scopes=["foo"])

        # Implicit grant
        with pytest.raises(errors.InvalidRequestFatalError, match=description):
            self.mobile.validate_authorization_request(uri.format("token"))
        with pytest.raises(errors.InvalidRequestFatalError, match=description):
            self.mobile.create_authorization_response(uri.format("token"), scopes=["foo"])

    def test_invalid_request_missing_response_type(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        uri = "https://i.b/auth?client_id=foo"

        # Authorization code
        with pytest.raises(errors.MissingResponseTypeError):
            self.web.validate_authorization_request(uri.format("code"))
        h, _, s = self.web.create_authorization_response(uri, scopes=["foo"])
        assert s == 302
        assert "Location" in h
        assert "error=invalid_request" in h["Location"]

        # Implicit grant
        with pytest.raises(errors.MissingResponseTypeError):
            self.mobile.validate_authorization_request(uri.format("token"))
        h, _, s = self.mobile.create_authorization_response(uri, scopes=["foo"])
        assert s == 302
        assert "Location" in h
        assert "error=invalid_request" in h["Location"]

    def test_unauthorized_client(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        self.validator.validate_grant_type.return_value = False
        self.validator.validate_response_type.return_value = False
        self.validator.authenticate_client.side_effect = self.set_client
        token_uri = "https://i.b/token"

        # Authorization code grant
        with pytest.raises(errors.UnauthorizedClientError):
            self.web.validate_authorization_request("https://i.b/auth?response_type=code&client_id=foo")
        _, body, _ = self.web.create_token_response(token_uri, body="grant_type=authorization_code&code=foo")
        assert json.loads(body)["error"] == "unauthorized_client"

        # Implicit grant
        with pytest.raises(errors.UnauthorizedClientError):
            self.mobile.validate_authorization_request("https://i.b/auth?response_type=token&client_id=foo")

        # Password credentials grant
        _, body, _ = self.legacy.create_token_response(token_uri, body="grant_type=password&username=foo&password=bar")
        assert json.loads(body)["error"] == "unauthorized_client"

        # Client credentials grant
        _, body, _ = self.backend.create_token_response(token_uri, body="grant_type=client_credentials")
        assert json.loads(body)["error"] == "unauthorized_client"

    def test_access_denied(self):
        self.validator.authenticate_client.side_effect = self.set_client
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        self.validator.confirm_redirect_uri.return_value = False
        token_uri = "https://i.b/token"
        _, body, _ = self.web.create_token_response(token_uri, body="grant_type=authorization_code&code=foo")
        assert json.loads(body)["error"] == "invalid_request"

    def test_access_denied_no_default_redirecturi(self):
        self.validator.authenticate_client.side_effect = self.set_client
        self.validator.get_default_redirect_uri.return_value = None
        token_uri = "https://i.b/token"
        _, body, _ = self.web.create_token_response(token_uri, body="grant_type=authorization_code&code=foo")
        assert json.loads(body)["error"] == "invalid_request"

    def test_unsupported_response_type(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"

        # Authorization code grant
        with pytest.raises(errors.UnsupportedResponseTypeError):
            self.web.validate_authorization_request("https://i.b/auth?response_type=foo&client_id=foo")

        # Implicit grant
        with pytest.raises(errors.UnsupportedResponseTypeError):
            self.mobile.validate_authorization_request("https://i.b/auth?response_type=foo&client_id=foo")

    def test_invalid_scope(self):
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"
        self.validator.validate_scopes.return_value = False
        self.validator.authenticate_client.side_effect = self.set_client

        # Authorization code grant
        with pytest.raises(errors.InvalidScopeError):
            self.web.validate_authorization_request("https://i.b/auth?response_type=code&client_id=foo")

        # Implicit grant
        with pytest.raises(errors.InvalidScopeError):
            self.mobile.validate_authorization_request("https://i.b/auth?response_type=token&client_id=foo")

        # Password credentials grant
        _, body, _ = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=password&username=foo&password=bar",
        )
        assert json.loads(body)["error"] == "invalid_scope"

        # Client credentials grant
        _, body, _ = self.backend.create_token_response("https://i.b/token", body="grant_type=client_credentials")
        assert json.loads(body)["error"] == "invalid_scope"

    def test_server_error(self):
        def raise_error(*args, **kwargs):
            raise ValueError()

        self.validator.validate_client_id.side_effect = raise_error
        self.validator.authenticate_client.side_effect = raise_error
        self.validator.get_default_redirect_uri.return_value = "https://i.b/cb"

        # Authorization code grant
        self.web.catch_errors = True
        _, _, s = self.web.create_authorization_response("https://i.b/auth?client_id=foo&response_type=code", scopes=["foo"])
        assert s == 500
        _, _, s = self.web.create_token_response(
            "https://i.b/token",
            body="grant_type=authorization_code&code=foo",
            scopes=["foo"],
        )
        assert s == 500

        # Implicit grant
        self.mobile.catch_errors = True
        _, _, s = self.mobile.create_authorization_response("https://i.b/auth?client_id=foo&response_type=token", scopes=["foo"])
        assert s == 500

        # Password credentials grant
        self.legacy.catch_errors = True
        _, _, s = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=password&username=foo&password=foo",
        )
        assert s == 500

        # Client credentials grant
        self.backend.catch_errors = True
        _, _, s = self.backend.create_token_response("https://i.b/token", body="grant_type=client_credentials")
        assert s == 500

    def test_temporarily_unavailable(self):
        # Authorization code grant
        self.web.available = False
        _, _, s = self.web.create_authorization_response("https://i.b/auth?client_id=foo&response_type=code", scopes=["foo"])
        assert s == 503
        _, _, s = self.web.create_token_response(
            "https://i.b/token",
            body="grant_type=authorization_code&code=foo",
            scopes=["foo"],
        )
        assert s == 503

        # Implicit grant
        self.mobile.available = False
        _, _, s = self.mobile.create_authorization_response("https://i.b/auth?client_id=foo&response_type=token", scopes=["foo"])
        assert s == 503

        # Password credentials grant
        self.legacy.available = False
        _, _, s = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=password&username=foo&password=foo",
        )
        assert s == 503

        # Client credentials grant
        self.backend.available = False
        _, _, s = self.backend.create_token_response("https://i.b/token", body="grant_type=client_credentials")
        assert s == 503

    def test_invalid_client(self):
        self.validator.authenticate_client.return_value = False
        self.validator.authenticate_client_id.return_value = False

        # Authorization code grant
        _, body, _ = self.web.create_token_response(
            "https://i.b/token",
            body="grant_type=authorization_code&code=foo",
        )
        assert json.loads(body)["error"] == "invalid_client"

        # Password credentials grant
        _, body, _ = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=password&username=foo&password=bar",
        )
        assert json.loads(body)["error"] == "invalid_client"

        # Client credentials grant
        _, body, _ = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=client_credentials",
        )
        assert json.loads(body)["error"] == "invalid_client"

    def test_invalid_grant(self):
        self.validator.authenticate_client.side_effect = self.set_client

        # Authorization code grant
        self.validator.validate_code.return_value = False
        _, body, _ = self.web.create_token_response("https://i.b/token", body="grant_type=authorization_code&code=foo")
        assert json.loads(body)["error"] == "invalid_grant"

        # Password credentials grant
        self.validator.validate_user.return_value = False
        _, body, _ = self.legacy.create_token_response("https://i.b/token", body="grant_type=password&username=foo&password=bar")
        assert json.loads(body)["error"] == "invalid_grant"

    def test_unsupported_grant_type(self):
        self.validator.authenticate_client.side_effect = self.set_client

        # Authorization code grant
        _, body, _ = self.web.create_token_response("https://i.b/token", body="grant_type=bar&code=foo")
        assert json.loads(body)["error"] == "unsupported_grant_type"

        # Password credentials grant
        _, body, _ = self.legacy.create_token_response(
            "https://i.b/token",
            body="grant_type=bar&username=foo&password=bar",
        )
        assert json.loads(body)["error"] == "unsupported_grant_type"

        # Client credentials grant
        _, body, _ = self.backend.create_token_response("https://i.b/token", body="grant_type=bar")
        assert json.loads(body)["error"] == "unsupported_grant_type"

    def test_invalid_request_method(self):
        test_methods = ["GET", "pUt", "dEleTe", "paTcH"]
        test_methods = test_methods + [x.lower() for x in test_methods] + [x.upper() for x in test_methods]
        for method in test_methods:
            self.validator.authenticate_client.side_effect = self.set_client

            uri = "http://i/b/token/"
            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.web.create_token_response(
                    uri,
                    body="grant_type=access_token&code=123",
                    http_method=method,
                )
            assert "Unsupported request method" in str(exc_info.value.description)

            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.legacy.create_token_response(
                    uri,
                    body="grant_type=access_token&code=123",
                    http_method=method,
                )
            assert "Unsupported request method" in str(exc_info.value.description)

            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.backend.create_token_response(
                    uri,
                    body="grant_type=access_token&code=123",
                    http_method=method,
                )
            assert "Unsupported request method" in str(exc_info.value.description)

    def test_invalid_post_request(self):
        self.validator.authenticate_client.side_effect = self.set_client
        for param in ["token", "secret", "code", "foo"]:
            uri = "https://i/b/token?" + urlencode([(param, "secret")])
            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.web.create_token_response(uri, body="grant_type=access_token&code=123")
            assert "URL query parameters are not allowed" in str(exc_info.value.description)

            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.legacy.create_token_response(uri, body="grant_type=access_token&code=123")
            assert "URL query parameters are not allowed" in str(exc_info.value.description)

            with pytest.raises(errors.InvalidRequestError) as exc_info:
                self.backend.create_token_response(uri, body="grant_type=access_token&code=123")
            assert "URL query parameters are not allowed" in str(exc_info.value.description)
