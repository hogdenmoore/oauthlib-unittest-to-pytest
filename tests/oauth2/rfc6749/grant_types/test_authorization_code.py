# MIGRATION: {"stage":"DONE","attempts":2,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import json
import pytest
from collections import Counter
from unittest import mock
import urllib.parse as urlparse

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749 import errors
from oauthlib.oauth2.rfc6749.grant_types import (
    AuthorizationCodeGrant,
    authorization_code,
)
from oauthlib.oauth2.rfc6749.tokens import BearerToken


def assert_url_equal(a, b, parse_fragment=False):
    """Assert two URLs are equal ignoring ordering of query (and fragment if requested)."""
    parsed_a = urlparse.urlparse(a, allow_fragments=parse_fragment)
    parsed_b = urlparse.urlparse(b, allow_fragments=parse_fragment)
    query_a = urlparse.parse_qsl(parsed_a.query)
    query_b = urlparse.parse_qsl(parsed_b.query)
    if parse_fragment:
        fragment_a = urlparse.parse_qsl(parsed_a.fragment)
        fragment_b = urlparse.parse_qsl(parsed_b.fragment)
        assert Counter(fragment_a) == Counter(fragment_b)
    else:
        assert parsed_a.fragment == parsed_b.fragment
    assert parsed_a.scheme == parsed_b.scheme
    assert parsed_a.netloc == parsed_b.netloc
    assert parsed_a.path == parsed_b.path
    assert parsed_a.params == parsed_b.params
    assert parsed_a.username == parsed_b.username
    assert parsed_a.password == parsed_b.password
    assert parsed_a.hostname == parsed_b.hostname
    assert parsed_a.port == parsed_b.port
    assert Counter(query_a) == Counter(query_b)


def assert_form_body_equal(a, b):
    """Assert two form-encoded bodies are equal ignoring ordering."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


class TestAuthorizationCodeGrant:
    def setup_method(self):
        self.request = Request("http://a.b/path")
        self.request.scopes = ("hello", "world")
        self.request.expires_in = 1800
        self.request.client = "batman"
        self.request.client_id = "abcdef"
        self.request.code = "1234"
        self.request.response_type = "code"
        self.request.grant_type = "authorization_code"
        self.request.redirect_uri = "https://a.b/cb"

        self.mock_validator = mock.MagicMock()
        self.mock_validator.is_pkce_required.return_value = False
        self.mock_validator.get_code_challenge.return_value = None
        self.mock_validator.is_origin_allowed.return_value = False
        self.mock_validator.authenticate_client.side_effect = self.set_client
        self.auth = AuthorizationCodeGrant(request_validator=self.mock_validator)

    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = "mocked"
        return True

    def setup_validators(self):
        self.authval1, self.authval2 = mock.Mock(), mock.Mock()
        self.authval1.return_value = {}
        self.authval2.return_value = {}
        self.tknval1, self.tknval2 = mock.Mock(), mock.Mock()
        self.tknval1.return_value = None
        self.tknval2.return_value = None
        self.auth.custom_validators.pre_token.append(self.tknval1)
        self.auth.custom_validators.post_token.append(self.tknval2)
        self.auth.custom_validators.pre_auth.append(self.authval1)
        self.auth.custom_validators.post_auth.append(self.authval2)

    def test_custom_auth_validators(self):
        self.setup_validators()

        bearer = BearerToken(self.mock_validator)
        self.auth.create_authorization_response(self.request, bearer)
        assert self.authval1.called
        assert self.authval2.called
        assert not self.tknval1.called
        assert not self.tknval2.called

    def test_custom_token_validators(self):
        self.setup_validators()

        bearer = BearerToken(self.mock_validator)
        self.auth.create_token_response(self.request, bearer)
        assert self.tknval1.called
        assert self.tknval2.called
        assert not self.authval1.called
        assert not self.authval2.called

    def test_create_authorization_grant(self):
        bearer = BearerToken(self.mock_validator)
        self.request.response_mode = "query"
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        grant = dict(Request(h["Location"]).uri_query_params)
        assert "code" in grant
        assert self.mock_validator.validate_redirect_uri.called
        assert self.mock_validator.validate_response_type.called
        assert self.mock_validator.validate_scopes.called

    def test_create_authorization_grant_no_scopes(self):
        bearer = BearerToken(self.mock_validator)
        self.request.response_mode = "query"
        self.request.scopes = []
        self.auth.create_authorization_response(self.request, bearer)

    def test_create_authorization_grant_state(self):
        self.request.state = "abc"
        self.request.redirect_uri = None
        self.request.response_mode = "query"
        self.mock_validator.get_default_redirect_uri.return_value = "https://a.b/cb"
        bearer = BearerToken(self.mock_validator)
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        grant = dict(Request(h["Location"]).uri_query_params)
        assert "code" in grant
        assert "state" in grant
        assert not self.mock_validator.validate_redirect_uri.called
        assert self.mock_validator.get_default_redirect_uri.called
        assert self.mock_validator.validate_response_type.called
        assert self.mock_validator.validate_scopes.called

    @mock.patch("oauthlib.common.generate_token")
    def test_create_authorization_response(self, generate_token):
        generate_token.return_value = "abc"
        bearer = BearerToken(self.mock_validator)
        self.request.response_mode = "query"
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], "https://a.b/cb?code=abc")
        self.request.response_mode = "fragment"
        h, _b, _s = self.auth.create_authorization_response(self.request, bearer)
        assert_url_equal(h["Location"], "https://a.b/cb#code=abc")

    def test_create_token_response(self):
        bearer = BearerToken(self.mock_validator)

        _h, token, _s = self.auth.create_token_response(self.request, bearer)
        token = json.loads(token)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" in token
        assert "expires_in" in token
        assert "scope" in token
        assert self.mock_validator.client_authentication_required.called
        assert self.mock_validator.authenticate_client.called
        assert self.mock_validator.validate_code.called
        assert self.mock_validator.confirm_redirect_uri.called
        assert self.mock_validator.validate_grant_type.called
        assert self.mock_validator.invalidate_authorization_code.called

    def test_create_token_response_without_refresh_token(self):
        self.auth.refresh_token = False  # Not to issue refresh token.

        bearer = BearerToken(self.mock_validator)
        _h, token, _s = self.auth.create_token_response(self.request, bearer)
        token = json.loads(token)
        assert self.mock_validator.save_token.call_count == 1
        assert "access_token" in token
        assert "refresh_token" not in token
        assert "expires_in" in token
        assert "scope" in token
        assert self.mock_validator.client_authentication_required.called
        assert self.mock_validator.authenticate_client.called
        assert self.mock_validator.validate_code.called
        assert self.mock_validator.confirm_redirect_uri.called
        assert self.mock_validator.validate_grant_type.called
        assert self.mock_validator.invalidate_authorization_code.called

    def test_invalid_request(self):
        del self.request.code
        with pytest.raises(errors.InvalidRequestError):
            self.auth.validate_token_request(self.request)

    def test_invalid_request_duplicates(self):
        request = mock.MagicMock(wraps=self.request)
        request.grant_type = "authorization_code"
        request.duplicate_params = ["client_id"]
        with pytest.raises(errors.InvalidRequestError):
            self.auth.validate_token_request(request)

    def test_authentication_required(self):
        """
        ensure client_authentication_required() is properly called
        """
        self.auth.validate_token_request(self.request)
        self.mock_validator.client_authentication_required.assert_called_once_with(self.request)

    def test_authenticate_client(self):
        self.mock_validator.authenticate_client.side_effect = None
        self.mock_validator.authenticate_client.return_value = False
        with pytest.raises(errors.InvalidClientError):
            self.auth.validate_token_request(self.request)

    def test_client_id_missing(self):
        self.mock_validator.authenticate_client.side_effect = None
        request = mock.MagicMock(wraps=self.request)
        request.grant_type = "authorization_code"
        del request.client.client_id
        with pytest.raises(NotImplementedError):
            self.auth.validate_token_request(request)

    def test_invalid_grant(self):
        self.request.client = "batman"
        self.mock_validator.authenticate_client = self.set_client
        self.mock_validator.validate_code.return_value = False
        with pytest.raises(errors.InvalidGrantError):
            self.auth.validate_token_request(self.request)

    def test_invalid_grant_type(self):
        self.request.grant_type = "foo"
        with pytest.raises(errors.UnsupportedGrantTypeError):
            self.auth.validate_token_request(self.request)

    def test_authenticate_client_id(self):
        self.mock_validator.client_authentication_required.return_value = False
        self.mock_validator.authenticate_client_id.return_value = False
        self.request.state = "abc"
        with pytest.raises(errors.InvalidClientError):
            self.auth.validate_token_request(self.request)

    def test_invalid_redirect_uri(self):
        self.mock_validator.confirm_redirect_uri.return_value = False
        with pytest.raises(errors.MismatchingRedirectURIError):
            self.auth.validate_token_request(self.request)

    # PKCE validate_authorization_request
    def test_pkce_challenge_missing(self):
        self.mock_validator.is_pkce_required.return_value = True
        with pytest.raises(errors.MissingCodeChallengeError):
            self.auth.validate_authorization_request(self.request)

    def test_pkce_default_method(self):
        for required in [True, False]:
            self.mock_validator.is_pkce_required.return_value = required
            self.request.code_challenge = "present"
            _, ri = self.auth.validate_authorization_request(self.request)
            assert "code_challenge" in ri
            assert "code_challenge_method" in ri
            assert ri["code_challenge"] == "present"
            assert ri["code_challenge_method"] == "plain"

    def test_pkce_wrong_method(self):
        for required in [True, False]:
            self.mock_validator.is_pkce_required.return_value = required
            self.request.code_challenge = "present"
            self.request.code_challenge_method = "foobar"
            with pytest.raises(errors.UnsupportedCodeChallengeMethodError):
                self.auth.validate_authorization_request(self.request)

    # PKCE validate_token_request
    def test_pkce_verifier_missing(self):
        self.mock_validator.is_pkce_required.return_value = True
        with pytest.raises(errors.MissingCodeVerifierError):
            self.auth.validate_token_request(self.request)

    # PKCE validate_token_request
    def test_pkce_required_verifier_missing_challenge_missing(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = None
        self.mock_validator.get_code_challenge.return_value = None
        with pytest.raises(errors.MissingCodeVerifierError):
            self.auth.validate_token_request(self.request)

    def test_pkce_required_verifier_missing_challenge_valid(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = None
        self.mock_validator.get_code_challenge.return_value = "foo"
        with pytest.raises(errors.MissingCodeVerifierError):
            self.auth.validate_token_request(self.request)

    def test_pkce_required_verifier_valid_challenge_missing(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = "foobar"
        self.mock_validator.get_code_challenge.return_value = None
        with pytest.raises(errors.InvalidGrantError):
            self.auth.validate_token_request(self.request)

    def test_pkce_required_verifier_valid_challenge_valid_method_valid(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = "foobar"
        self.mock_validator.get_code_challenge.return_value = "foobar"
        self.mock_validator.get_code_challenge_method.return_value = "plain"
        self.auth.validate_token_request(self.request)

    def test_pkce_required_verifier_invalid_challenge_valid_method_valid(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = "foobar"
        self.mock_validator.get_code_challenge.return_value = "raboof"
        self.mock_validator.get_code_challenge_method.return_value = "plain"
        with pytest.raises(errors.InvalidGrantError):
            self.auth.validate_token_request(self.request)

    def test_pkce_required_verifier_valid_challenge_valid_method_wrong(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = "present"
        self.mock_validator.get_code_challenge.return_value = "foobar"
        self.mock_validator.get_code_challenge_method.return_value = "cryptic_method"
        with pytest.raises(errors.ServerError):
            self.auth.validate_token_request(self.request)

    def test_pkce_verifier_valid_challenge_valid_method_missing(self):
        self.mock_validator.is_pkce_required.return_value = True
        self.request.code_verifier = "present"
        self.mock_validator.get_code_challenge.return_value = "foobar"
        self.mock_validator.get_code_challenge_method.return_value = None
        with pytest.raises(errors.InvalidGrantError):
            self.auth.validate_token_request(self.request)

    def test_pkce_optional_verifier_valid_challenge_missing(self):
        self.mock_validator.is_pkce_required.return_value = False
        self.request.code_verifier = "present"
        self.mock_validator.get_code_challenge.return_value = None
        self.auth.validate_token_request(self.request)

    def test_pkce_optional_verifier_missing_challenge_valid(self):
        self.mock_validator.is_pkce_required.return_value = False
        self.request.code_verifier = None
        self.mock_validator.get_code_challenge.return_value = "foobar"
        with pytest.raises(errors.MissingCodeVerifierError):
            self.auth.validate_token_request(self.request)

    # PKCE functions
    def test_wrong_code_challenge_method_plain(self):
        assert not authorization_code.code_challenge_method_plain("foo", "bar")

    def test_correct_code_challenge_method_plain(self):
        assert authorization_code.code_challenge_method_plain("foo", "foo")

    def test_wrong_code_challenge_method_s256(self):
        assert not authorization_code.code_challenge_method_s256("foo", "bar")

    def test_correct_code_challenge_method_s256(self):
        # "abcd" as verifier gives a '+' to base64
        assert authorization_code.code_challenge_method_s256("abcd", "iNQmb9TmM40TuEX88olXnSCciXgjuSF9o-Fhk28DFYk")
        # "/" as verifier gives a '/' and '+' to base64
        assert authorization_code.code_challenge_method_s256("/", "il7asoJjJEMhngUeSt4tHVu8Zxx4EFG_FDeJfL3-oPE")
        # Example from PKCE RFC
        assert authorization_code.code_challenge_method_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_code_modifier_called(self):
        bearer = BearerToken(self.mock_validator)
        code_modifier = mock.MagicMock(wraps=lambda grant, *a: grant)
        self.auth.register_code_modifier(code_modifier)
        self.auth.create_authorization_response(self.request, bearer)
        code_modifier.assert_called_once()

    def test_hybrid_token_save(self):
        bearer = BearerToken(self.mock_validator)
        self.auth.register_code_modifier(lambda grant, *a: dict(list(grant.items()) + [("access_token", 1)]))
        self.auth.create_authorization_response(self.request, bearer)
        self.mock_validator.save_token.assert_called_once()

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
