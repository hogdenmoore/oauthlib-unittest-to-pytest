# MIGRATION: {"stage":"DONE","attempts":10,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import os
import urllib.parse as urlparse
from collections import Counter

import pytest

from oauthlib import signals
from oauthlib.oauth2 import WebApplicationClient
from oauthlib.oauth2.rfc6749 import errors


# Helper assertions that were previously added to unittest.TestCase
def assert_url_equal(a, b, parse_fragment=False):
    """Assert that two URLs are equal, ignoring order of query parameters
    (and fragment parameters if ``parse_fragment`` is True)."""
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
    """Assert that two URL-encoded form bodies are equal, ignoring order."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


@pytest.fixture(autouse=True)
def _mock_time(monkeypatch):
    """Patch time.time globally for the test module."""
    monkeypatch.setattr("time.time", lambda: 1000)


class WebApplicationClientTest:
    __test__ = True  # ensure pytest collects this class

    client_id = "someclientid"
    client_secret = "someclientsecret"
    uri = "https://example.com/path?query=world"
    uri_id = uri + "&response_type=code&client_id=" + client_id
    uri_redirect = uri_id + "&redirect_uri=http%3A%2F%2Fmy.page.com%2Fcallback"
    redirect_uri = "http://my.page.com/callback"
    code_verifier = "code_verifier"
    scope = ["/profile"]
    state = "xyz"
    code_challenge = "code_challenge"
    code_challenge_method = "S256"
    uri_scope = uri_id + "&scope=%2Fprofile"
    uri_state = uri_id + "&state=" + state
    uri_code_challenge = uri_id + "&code_challenge=" + code_challenge + "&code_challenge_method=" + code_challenge_method
    uri_code_challenge_method = uri_id + "&code_challenge=" + code_challenge + "&code_challenge_method=plain"
    kwargs = {"some": "providers", "require": "extra arguments"}
    uri_kwargs = uri_id + "&some=providers&require=extra+arguments"
    uri_authorize_code = uri_redirect + "&scope=%2Fprofile&state=" + state

    code = "zzzzaaaa"
    body = "not=empty"

    body_code = "not=empty&grant_type=authorization_code&code={}&client_id={}".format(code, client_id)
    body_redirect = body_code + "&redirect_uri=http%3A%2F%2Fmy.page.com%2Fcallback"
    body_code_verifier = body_code + "&code_verifier=code_verifier"
    body_kwargs = body_code + "&some=providers&require=extra+arguments"

    response_uri = "https://client.example.com/cb?code=zzzzaaaa&state=xyz"
    response = {"code": "zzzzaaaa", "state": "xyz"}

    token_json = '{   "access_token":"2YotnFZFEjr1zCsicMWpAA",    "token_type":"example",    "expires_in":3600,    "scope":"/profile",    "refresh_token":"tGzv3JOkF0G5Qx2TlKWIA",    "example_parameter":"example_value"}'
    token = {
        "access_token": "2YotnFZFEjr1zCsicMWpAA",
        "token_type": "example",
        "expires_in": 3600,
        "expires_at": 4600,
        "scope": scope,
        "refresh_token": "tGzv3JOkF0G5Qx2TlKWIA",
        "example_parameter": "example_value",
    }

    def test_auth_grant_uri(self):
        client = WebApplicationClient(self.client_id)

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

        # with code_challenge and code_challenge_method
        uri = client.prepare_request_uri(
            self.uri,
            code_challenge=self.code_challenge,
            code_challenge_method=self.code_challenge_method,
        )
        assert_url_equal(uri, self.uri_code_challenge)

        # with no code_challenge_method
        uri = client.prepare_request_uri(self.uri, code_challenge=self.code_challenge)
        assert_url_equal(uri, self.uri_code_challenge_method)

        # With extra parameters through kwargs
        uri = client.prepare_request_uri(self.uri, **self.kwargs)
        assert_url_equal(uri, self.uri_kwargs)

    def test_request_body(self):
        client = WebApplicationClient(self.client_id, code=self.code)

        # Basic, no extra arguments
        body = client.prepare_request_body(body=self.body)
        assert_form_body_equal(body, self.body_code)

        rclient = WebApplicationClient(self.client_id)
        body = rclient.prepare_request_body(code=self.code, body=self.body)
        assert_form_body_equal(body, self.body_code)

        # With redirection uri
        body = client.prepare_request_body(body=self.body, redirect_uri=self.redirect_uri)
        assert_form_body_equal(body, self.body_redirect)

        # With code verifier
        body = client.prepare_request_body(body=self.body, code_verifier=self.code_verifier)
        assert_form_body_equal(body, self.body_code_verifier)

        # With extra parameters
        body = client.prepare_request_body(body=self.body, **self.kwargs)
        assert_form_body_equal(body, self.body_kwargs)

    def test_parse_grant_uri_response(self):
        client = WebApplicationClient(self.client_id)

        # Parse code and state
        response = client.parse_request_uri_response(self.response_uri, state=self.state)
        assert response == self.response
        assert client.code == self.code

        # Mismatching state
        with pytest.raises(errors.MismatchingStateError):
            client.parse_request_uri_response(self.response_uri, state="invalid")

    def test_populate_attributes(self):
        client = WebApplicationClient(self.client_id)

        response_uri = self.response_uri + "&access_token=EVIL-TOKEN" + "&refresh_token=EVIL-TOKEN" + "&mac_key=EVIL-KEY"

        client.parse_request_uri_response(response_uri, self.state)

        assert client.code == self.code

        # We must not accidentally pick up any further security
        # credentials at this point.
        assert client.access_token is None
        assert client.refresh_token is None
        assert client.mac_key is None

    def test_parse_token_response(self):
        client = WebApplicationClient(self.client_id)

        # Parse code and state
        response = client.parse_request_body_response(self.token_json, scope=self.scope)
        assert response == self.token
        assert client.access_token == response.get("access_token")
        assert client.refresh_token == response.get("refresh_token")
        assert client.token_type == response.get("token_type")

        # Mismatching state raises a warning
        with pytest.raises(Warning):
            client.parse_request_body_response(self.token_json, scope="invalid")

        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
        token = client.parse_request_body_response(self.token_json, scope="invalid")
        assert token.scope_changed

        scope_changes_recorded = []

        def record_scope_change(sender, message, old, new):
            scope_changes_recorded.append((message, old, new))

        signals.scope_changed.connect(record_scope_change)
        try:
            client.parse_request_body_response(self.token_json, scope="invalid")
            assert len(scope_changes_recorded) == 1
            message, old, new = scope_changes_recorded[0]
            assert message == 'Scope has changed from "invalid" to "/profile".'
            assert old == ["invalid"]
            assert new == ["/profile"]
        finally:
            signals.scope_changed.disconnect(record_scope_change)
        del os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"]

    def test_prepare_authorization_request(self):
        client = WebApplicationClient(self.client_id)

        url, header, body = client.prepare_authorization_request(self.uri, redirect_url=self.redirect_uri, state=self.state, scope=self.scope)
        assert_url_equal(url, self.uri_authorize_code)
        # verify default header and body only
        assert header == {"Content-Type": "application/x-www-form-urlencoded"}
        assert body == ""

    def test_prepare_request_body(self):
        """
        see issue #585
            https://github.com/oauthlib/oauthlib/issues/585

        `prepare_request_body` should support the following scenarios:
            1. Include client_id alone in the body (default)
            2. Include client_id and client_secret in auth and not include them in the body (RFC preferred solution)
            3. Include client_id and client_secret in the body (RFC alternative solution)
            4. Include client_id in the body and an empty string for client_secret.
        """
        client = WebApplicationClient(self.client_id)

        # scenario 1, default behavior to include `client_id`
        r1 = client.prepare_request_body()
        assert r1 == f"grant_type=authorization_code&client_id={self.client_id}"

        r1b = client.prepare_request_body(include_client_id=True)
        assert r1b == f"grant_type=authorization_code&client_id={self.client_id}"

        # scenario 2, do not include `client_id` in the body, so it can be sent in auth.
        r2 = client.prepare_request_body(include_client_id=False)
        assert r2 == "grant_type=authorization_code"

        # scenario 3, Include client_id and client_secret in the body (RFC alternative solution)
        # the order of kwargs being appended is not guaranteed. for brevity, check the 2 permutations instead of sorting
        r3 = client.prepare_request_body(client_secret=self.client_secret)
        r3_params = dict(urlparse.parse_qsl(r3, keep_blank_values=True))
        assert len(r3_params.keys()) == 3
        assert r3_params["grant_type"] == "authorization_code"
        assert r3_params["client_id"] == self.client_id
        assert r3_params["client_secret"] == self.client_secret

        r3b = client.prepare_request_body(include_client_id=True, client_secret=self.client_secret)
        r3b_params = dict(urlparse.parse_qsl(r3b, keep_blank_values=True))
        assert len(r3b_params.keys()) == 3
        assert r3b_params["grant_type"] == "authorization_code"
        assert r3b_params["client_id"] == self.client_id
        assert r3b_params["client_secret"] == self.client_secret

        # scenario 4, `client_secret` is an empty string
        r4 = client.prepare_request_body(include_client_id=True, client_secret="")
        r4_params = dict(urlparse.parse_qsl(r4, keep_blank_values=True))
        assert len(r4_params.keys()) == 3
        assert r4_params["grant_type"] == "authorization_code"
        assert r4_params["client_id"] == self.client_id
        assert r4_params["client_secret"] == ""

        # scenario 4b, `client_secret` is `None`
        r4b = client.prepare_request_body(include_client_id=True, client_secret=None)
        r4b_params = dict(urlparse.parse_qsl(r4b, keep_blank_values=True))
        assert len(r4b_params.keys()) == 2
        assert r4b_params["grant_type"] == "authorization_code"
        assert r4b_params["client_id"] == self.client_id

        # scenario Warnings
        # warning1 - raise a DeprecationWarning if a `client_id` is submitted
        with pytest.warns(DeprecationWarning, match=r".*"):
            client.prepare_request_body(client_id=self.client_id)

        # scenario Exceptions
        # exception1 - raise a ValueError if the a different `client_id` is submitted
        with pytest.warns(DeprecationWarning, match=r".*"), pytest.raises(ValueError, match=r".*"):
            client.prepare_request_body(client_id="different_client_id")

    def test_expires_in_as_str(self):
        """
        see regression issue #906
        """

        client = WebApplicationClient(
            client_id="dummy",
            token={"access_token": "xyz", "expires_in": "3600"},
        )
        assert client is not None

        client = WebApplicationClient(
            client_id="dummy",
            token={"access_token": "xyz", "expires_in": 3600},
        )
        assert client is not None

        client = WebApplicationClient(
            client_id="dummy",
            token={"access_token": "xyz", "expires_in": 3600.12},
        )
        assert client is not None
