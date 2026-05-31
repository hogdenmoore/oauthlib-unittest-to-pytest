# MIGRATION: {"stage":"DONE","attempts":6,"tier":0,"model":"openai/gpt-oss-120b"}
from urllib import parse as urlparse
from collections import Counter

from oauthlib.oauth2 import DeviceClient


def assert_url_equal(a, b, parse_fragment=False):
    """Assert that two URLs are equal, ignoring order of query parameters (and
    fragment parameters when ``parse_fragment`` is True)."""
    parsed_a = urlparse.urlparse(a, allow_fragments=parse_fragment)
    parsed_b = urlparse.urlparse(b, allow_fragments=parse_fragment)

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

    query_a = urlparse.parse_qsl(parsed_a.query)
    query_b = urlparse.parse_qsl(parsed_b.query)
    assert Counter(query_a) == Counter(query_b)


def assert_form_body_equal(a, b):
    """Assert that two URL-encoded form bodies are equal, ignoring order of
    parameters."""
    assert Counter(urlparse.parse_qsl(a)) == Counter(urlparse.parse_qsl(b))


class TestDeviceClient:
    client_id = "someclientid"
    kwargs = {"some": "providers", "require": "extra arguments"}

    client_secret = "asecret"

    device_code = "somedevicecode"

    scope = ["profile", "email"]

    body = "not=empty"

    body_up = "not=empty&grant_type=urn:ietf:params:oauth:grant-type:device_code"
    body_code = body_up + "&device_code=somedevicecode"
    body_kwargs = body_code + "&some=providers&require=extra+arguments"

    uri = "https://example.com/path?query=world"
    uri_id = uri + "&client_id=" + client_id
    uri_grant = uri_id + "&grant_type=urn:ietf:params:oauth:grant-type:device_code"
    uri_secret = uri_grant + "&client_secret=asecret"
    uri_scope = uri_secret + "&scope=profile+email"

    def test_request_body(self):
        client = DeviceClient(self.client_id)

        # Basic, no extra arguments
        body = client.prepare_request_body(self.device_code, body=self.body)
        assert_form_body_equal(body, self.body_code)

        rclient = DeviceClient(self.client_id)
        body = rclient.prepare_request_body(self.device_code, body=self.body)
        assert_form_body_equal(body, self.body_code)

        # With extra parameters
        body = client.prepare_request_body(self.device_code, body=self.body, **self.kwargs)
        assert_form_body_equal(body, self.body_kwargs)

    def test_request_uri(self):
        client = DeviceClient(self.client_id)

        uri = client.prepare_request_uri(self.uri)
        assert_url_equal(uri, self.uri_grant)

        client = DeviceClient(self.client_id, client_secret=self.client_secret)
        uri = client.prepare_request_uri(self.uri)
        assert_url_equal(uri, self.uri_secret)

        uri = client.prepare_request_uri(self.uri, scope=self.scope)
        assert_url_equal(uri, self.uri_scope)
