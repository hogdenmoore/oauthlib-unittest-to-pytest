# MIGRATION: {"stage":"DONE","attempts":5,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from unittest import mock
from urllib.parse import urlencode, urlparse, parse_qsl
from collections import Counter

from oauthlib.oauth2 import InvalidRequestError
from oauthlib.oauth2.rfc6749.endpoints.authorization import AuthorizationEndpoint
from oauthlib.oauth2.rfc6749.tokens import BearerToken
from oauthlib.openid.connect.core.grant_types import AuthorizationCodeGrant


def assert_url_equal(a, b, parse_fragment=False):
    """
    Assert that two URLs are equivalent, ignoring the order of query parameters
    (and optionally fragment parameters).
    """
    parsed_a = urlparse(a, allow_fragments=parse_fragment)
    parsed_b = urlparse(b, allow_fragments=parse_fragment)

    query_a = parse_qsl(parsed_a.query)
    query_b = parse_qsl(parsed_b.query)

    if parse_fragment:
        fragment_a = parse_qsl(parsed_a.fragment)
        fragment_b = parse_qsl(parsed_b.fragment)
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


class TestOpenIDConnectEndpoint:
    def setup_method(self):
        self.mock_validator = mock.MagicMock()
        self.mock_validator.authenticate_client.side_effect = self.set_client
        grant = AuthorizationCodeGrant(request_validator=self.mock_validator)
        bearer = BearerToken(self.mock_validator)
        self.endpoint = AuthorizationEndpoint(grant, bearer, response_types={"code": grant})
        params = {
            "prompt": "consent",
            "display": "touch",
            "nonce": "abcd",
            "state": "abc",
            "redirect_uri": "https://a.b/cb",
            "response_type": "code",
            "client_id": "abcdef",
            "scope": "hello openid",
            "ui_locales": "en-US",
        }
        self.url = "http://a.b/path?" + urlencode(params)

    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = "mocked"
        return True

    @mock.patch("oauthlib.common.generate_token")
    def test_authorization_endpoint_handles_prompt(self, generate_token):
        generate_token.return_value = "MOCK_CODE"
        # In the GET view:
        scopes, creds = self.endpoint.validate_authorization_request(self.url)
        # In the POST view:
        creds["scopes"] = scopes
        h, b, s = self.endpoint.create_authorization_response(self.url, credentials=creds)
        expected = "https://a.b/cb?state=abc&code=MOCK_CODE"
        assert_url_equal(h["Location"], expected)
        assert b is None
        assert s == 302

    def test_prompt_none_exclusiveness(self):
        """
        Test that prompt=none can't be used with another prompt value.
        """
        params = {
            "prompt": "none consent",
            "state": "abc",
            "redirect_uri": "https://a.b/cb",
            "response_type": "code",
            "client_id": "abcdef",
            "scope": "hello openid",
        }
        url = "http://a.b/path?" + urlencode(params)
        with pytest.raises(InvalidRequestError):
            self.endpoint.validate_authorization_request(url)

    def test_oidc_params_preservation(self):
        """
        Test that the nonce parameter is passed through.
        """
        _scopes, creds = self.endpoint.validate_authorization_request(self.url)

        assert creds["prompt"] == {"consent"}
        assert creds["nonce"] == "abcd"
        assert creds["display"] == "touch"
        assert creds["ui_locales"] == ["en-US"]
