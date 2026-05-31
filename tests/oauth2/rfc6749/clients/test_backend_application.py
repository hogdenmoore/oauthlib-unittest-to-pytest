# MIGRATION: {"stage":"DONE","attempts":4,"tier":0,"model":"openai/gpt-oss-120b"}
# -*- coding: utf-8 -*-
import os
import urllib.parse as urlparse
from collections import Counter

import pytest
from unittest.mock import patch

from oauthlib import signals
from oauthlib.oauth2 import BackendApplicationClient


# Helper functions that replace custom TestCase assertions
def assert_form_body_equal(a, b):
    """
    Assert that two URL-encoded form bodies are equivalent, ignoring order.
    """
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


@patch("time.time", new=lambda: 1000)
class BackendApplicationClientTest:
    __test__ = True  # ensure pytest collects this class despite its name

    client_id = "someclientid"
    client_secret = "someclientsecret"
    scope = ["/profile"]
    kwargs = {"some": "providers", "require": "extra arguments"}

    body = "not=empty"

    body_up = "not=empty&grant_type=client_credentials"
    body_kwargs = body_up + "&some=providers&require=extra+arguments"

    token_json = '{   "access_token":"2YotnFZFEjr1zCsicMWpAA",    "token_type":"example",    "expires_in":3600,    "scope":"/profile",    "example_parameter":"example_value"}'
    token = {"access_token": "2YotnFZFEjr1zCsicMWpAA", "token_type": "example", "expires_in": 3600, "expires_at": 4600, "scope": ["/profile"], "example_parameter": "example_value"}

    def test_request_body(self):
        client = BackendApplicationClient(self.client_id)

        # Basic, no extra arguments
        body = client.prepare_request_body(body=self.body)
        assert_form_body_equal(body, self.body_up)

        rclient = BackendApplicationClient(self.client_id)
        body = rclient.prepare_request_body(body=self.body)
        assert_form_body_equal(body, self.body_up)

        # With extra parameters
        body = client.prepare_request_body(body=self.body, **self.kwargs)
        assert_form_body_equal(body, self.body_kwargs)

    def test_parse_token_response(self):
        client = BackendApplicationClient(self.client_id)

        # Parse code and state
        response = client.parse_request_body_response(self.token_json, scope=self.scope)
        assert response == self.token
        assert client.access_token == response.get("access_token")
        assert client.refresh_token == response.get("refresh_token")
        assert client.token_type == response.get("token_type")

        # Mismatching state
        with pytest.raises(Warning):
            client.parse_request_body_response(self.token_json, scope="invalid")

        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "3"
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
