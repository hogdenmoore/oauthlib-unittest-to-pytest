# MIGRATION: {"stage":"DONE","attempts":9,"tier":0,"model":"openai/gpt-oss-120b"}
import pytest
from oauthlib.oauth1.rfc5849.utils import (
    filter_params,
    filter_oauth_params,
    escape,
    unescape,
    parse_authorization_header,
)


class TestUtils:
    sample_params_list = [
        ("notoauth", "shouldnotbehere"),
        ("oauth_consumer_key", "9djdj82h48djs9d2"),
        ("oauth_token", "kkk9d7dh3k39sjv7"),
        ("notoautheither", "shouldnotbehere"),
    ]

    sample_params_dict = {
        "notoauth": "shouldnotbehere",
        "oauth_consumer_key": "9djdj82h48djs9d2",
        "oauth_token": "kkk9d7dh3k39sjv7",
        "notoautheither": "shouldnotbehere",
    }

    sample_params_unicode_list = [
        ("notoauth", "shouldnotbehere"),
        ("oauth_consumer_key", "9djdj82h48djs9d2"),
        ("oauth_token", "kkk9d7dh3k39sjv7"),
        ("notoautheither", "shouldnotbehere"),
    ]

    sample_params_unicode_dict = {
        "notoauth": "shouldnotbehere",
        "oauth_consumer_key": "9djdj82h48djs9d2",
        "oauth_token": "kkk9d7dh3k39sjv7",
        "notoautheither": "shouldnotbehere",
    }

    authorization_header = (
        'OAuth realm="Example", oauth_consumer_key="9djdj82h48djs9d2", oauth_token="kkk9d7dh3k39sjv7", oauth_signature_method="HMAC-SHA1", oauth_timestamp="137131201", oauth_nonce="7d8f3e4a", oauth_signature="djosJKDKJSD8743243%2Fjdk33klY%3D"'
    ).strip()

    bad_authorization_headers = (
        "OAuth",
        "OAuth oauth_nonce=",
        "Negotiate b2F1dGhsaWI=",
        "OA",
    )

    def test_filter_params(self):
        @filter_params
        def special_test_function(params, realm=None):
            """I am a special test function"""
            return "OAuth " + ",".join(["=".join([k, v]) for k, v in params])

        assert special_test_function.__doc__ == "I am a special test function"

        filtered_params = special_test_function(self.sample_params_list)
        assert "notoauth" not in filtered_params
        assert "oauth_consumer_key" in filtered_params
        assert "oauth_token" in filtered_params
        assert "notoautheither" not in filtered_params

    def test_filter_oauth_params(self):
        assert len(self.sample_params_list) == 4

        filtered_params = filter_oauth_params(self.sample_params_list)
        assert len(filtered_params) == 2
        assert filtered_params[0][0].startswith("oauth")
        assert filtered_params[1][0].startswith("oauth")

        assert len(self.sample_params_dict) == 4

        filtered_params = filter_oauth_params(self.sample_params_dict)
        assert len(filtered_params) == 2
        assert filtered_params[0][0].startswith("oauth")
        assert filtered_params[1][0].startswith("oauth")

    def test_escape(self):
        with pytest.raises(ValueError, match="Only unicode objects are escapable"):
            escape(b"I am a string type. Not a unicode type.")
        assert escape("I am a unicode type.") == "I%20am%20a%20unicode%20type."
        assert isinstance(escape("I am a unicode type."), str)

    def test_unescape(self):
        with pytest.raises(ValueError, match="Only unicode objects are unescapable"):
            unescape(b"I am a string type. Not a unicode type.")
        assert unescape("I%20am%20a%20unicode%20type.") == "I am a unicode type."
        assert isinstance(unescape("I%20am%20a%20unicode%20type."), str)

    def test_parse_authorization_header(self):
        authorization_headers = parse_authorization_header(self.authorization_header)

        assert isinstance(authorization_headers, list)

        for header in authorization_headers:
            assert isinstance(header, tuple)

        for k, v in authorization_headers:
            assert isinstance(k, str)
            assert isinstance(v, str)

        correct_headers = [
            ("oauth_nonce", "7d8f3e4a"),
            ("oauth_timestamp", "137131201"),
            ("oauth_consumer_key", "9djdj82h48djs9d2"),
            ("oauth_signature", "djosJKDKJSD8743243%2Fjdk33klY%3D"),
            ("oauth_signature_method", "HMAC-SHA1"),
            ("oauth_token", "kkk9d7dh3k39sjv7"),
            ("realm", "Example"),
        ]
        assert sorted(authorization_headers) == sorted(correct_headers)

        for header in self.bad_authorization_headers:
            with pytest.raises(ValueError, match="Malformed authorization header"):
                parse_authorization_header(header)
