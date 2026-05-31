# MIGRATION: {"stage":"DONE","attempts":6,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
from unittest import mock
import urllib.parse as urlparse
from collections import Counter

from oauthlib.common import Request
from oauthlib.oauth2.rfc6749.grant_types import ImplicitGrant
from oauthlib.oauth2.rfc6749.tokens import BearerToken


def assert_url_equal(a, b, parse_fragment=False):
    """Compare two URLs ignoring order of query (and fragment if requested)."""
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
    """Compare two URL-encoded form bodies ignoring parameter order."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


class TestImplicitGrant:
    def setup_method(self):
        mock_client = mock.MagicMock()
        mock_client.user.return_value = "mocked user"
        self.request = Request("http://a.b/path")
        self.request.scopes = ("hello", "world")
        self.request.client = mock_client
        self.request.client_id = "abcdef"
        self.request.response_type = "token"
        self.request.state = "xyz"
        self.request.redirect_uri = "https://b.c/p"

        self.mock_validator = mock.MagicMock()
        self.auth = ImplicitGrant(request_validator=self.mock_validator)

    @mock.patch("oauthlib.common.generate_token")
    def test_create_token_response(self, generate_token):
        generate_token.return_value = "1234"
        bearer = BearerToken(self.mock_validator, expires_in=1800)

        h, _b, s = self.auth.create_token_response(self.request, bearer)
        correct_uri = "https://b.c/p#access_token=1234&token_type=Bearer&expires_in=1800&state=xyz&scope=hello+world"
        assert s == 302
        assert_url_equal(h["Location"], correct_uri, parse_fragment=True)
        assert self.mock_validator.save_token.call_count == 1

        correct_uri = "https://b.c/p?access_token=1234&token_type=Bearer&expires_in=1800&state=xyz&scope=hello+world"
        self.request.response_mode = "query"
        h, _b, s = self.auth.create_token_response(self.request, bearer)
        assert_url_equal(h["Location"], correct_uri)

    def test_custom_validators(self):
        self.authval1, self.authval2 = mock.Mock(), mock.Mock()
        self.tknval1, self.tknval2 = mock.Mock(), mock.Mock()
        for val in (self.authval1, self.authval2):
            val.return_value = {}
        for val in (self.tknval1, self.tknval2):
            val.return_value = None
        self.auth.custom_validators.pre_token.append(self.tknval1)
        self.auth.custom_validators.post_token.append(self.tknval2)
        self.auth.custom_validators.pre_auth.append(self.authval1)
        self.auth.custom_validators.post_auth.append(self.authval2)

        bearer = BearerToken(self.mock_validator)
        self.auth.create_token_response(self.request, bearer)
        assert self.tknval1.called
        assert self.tknval2.called
        assert self.authval1.called
        assert self.authval2.called

    def test_error_response(self):
        pass
