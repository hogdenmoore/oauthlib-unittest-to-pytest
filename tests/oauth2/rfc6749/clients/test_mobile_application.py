# MIGRATION: {"stage":"DONE","attempts":5,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import os
import urllib.parse as urlparse
from collections import Counter

import pytest
from unittest.mock import patch

from oauthlib import signals
from oauthlib.oauth2 import MobileApplicationClient


def assert_url_equal(a, b, parse_fragment=False):
    """
    URL comparison where query param order is insignificant.
    Mirrors the original TestCase.assertURLEqual helper.
    """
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


@patch("time.time", new=lambda: 1000)
class MobileApplicationClientTest:
    __test__ = True  # ensure pytest collects this class despite its name

    client_id = "someclientid"
    uri = "https://example.com/path?query=world"
    uri_id = uri + "&response_type=token&client_id=" + client_id
    uri_redirect = uri_id + "&redirect_uri=http%3A%2F%2Fmy.page.com%2Fcallback"
    redirect_uri = "http://my.page.com/callback"
    scope = ["/profile"]
    state = "xyz"
    uri_scope = uri_id + "&scope=%2Fprofile"
    uri_state = uri_id + "&state=" + state
    kwargs = {"some": "providers", "require": "extra arguments"}
    uri_kwargs = uri_id + "&some=providers&require=extra+arguments"

    code = "zzzzaaaa"

    response_uri = "https://client.example.com/cb?#access_token=2YotnFZFEjr1zCsicMWpAA&token_type=example&expires_in=3600&scope=%2Fprofile&example_parameter=example_value"
    token = {"access_token": "2YotnFZFEjr1zCsicMWpAA", "token_type": "example", "expires_in": 3600, "expires_at": 4600, "scope": scope, "example_parameter": "example_value"}

    def test_implicit_token_uri(self):
        client = MobileApplicationClient(self.client_id)

        # Basic, no extra arguments
        uri = client.prepare_request_uri(self.uri)
        assert_url_equal(uri, self.uri_id)

        # With redirection uri
        uri = client.prepare_request_uri(self.uri, redirect_uri=self.redirect_uri)
        assert_url_equal(uri, self.uri_redirect)

        # With scope
        uri = client.prepare_request_uri(self.uri, scope=self.scope)
        assert_url_equal(uri, self.uri_scope)

        # With state
        uri = client.prepare_request_uri(self.uri, state=self.state)
        assert_url_equal(uri, self.uri_state)

        # With extra parameters through kwargs
        uri = client.prepare_request_uri(self.uri, **self.kwargs)
        assert_url_equal(uri, self.uri_kwargs)

    def test_populate_attributes(self):
        client = MobileApplicationClient(self.client_id)

        response_uri = self.response_uri + "&code=EVIL-CODE"

        client.parse_request_uri_response(response_uri, scope=self.scope)

        # We must not accidentally pick up any further security
        # credentials at this point.
        assert client.code is None

    def test_parse_token_response(self):
        client = MobileApplicationClient(self.client_id)

        # Parse code and state
        response = client.parse_request_uri_response(self.response_uri, scope=self.scope)
        assert response == self.token
        assert client.access_token == response.get("access_token")
        assert client.refresh_token == response.get("refresh_token")
        assert client.token_type == response.get("token_type")

        # Mismatching scope
        with pytest.raises(Warning):
            client.parse_request_uri_response(self.response_uri, scope="invalid")
        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "4"
        token = client.parse_request_uri_response(self.response_uri, scope="invalid")
        assert token.scope_changed

        scope_changes_recorded = []

        def record_scope_change(sender, message, old, new):
            scope_changes_recorded.append((message, old, new))

        signals.scope_changed.connect(record_scope_change)
        try:
            client.parse_request_uri_response(self.response_uri, scope="invalid")
            assert len(scope_changes_recorded) == 1
            message, old, new = scope_changes_recorded[0]
            assert message == 'Scope has changed from "invalid" to "/profile".'
            assert old == ["invalid"]
            assert new == ["/profile"]
        finally:
            signals.scope_changed.disconnect(record_scope_change)
        del os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"]
