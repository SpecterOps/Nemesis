"""Tests that placeholder templates are matched literally and cannot cause catastrophic backtracking."""

import time
from unittest.mock import MagicMock

import pytest
from file_linking.placeholder_resolver import MAX_PLACEHOLDERS_PER_TEMPLATE, PlaceholderResolver

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
GUID = "0123abcd-4567-89ef-0123-456789abcdef"


@pytest.fixture
def resolver():
    return PlaceholderResolver(MagicMock())


class TestLiteralMatching:
    def test_program_files_x86_matches(self, resolver):
        template = "/C:/Program Files (x86)/App/<WINDOWS_USERNAME>/config.ini"
        pattern = resolver._convert_placeholder_to_regex(template)

        match = pattern.match("/C:/Program Files (x86)/App/alice/config.ini")
        assert match is not None
        assert match.groups() == ("alice",)
        assert (
            resolver._replace_placeholders_with_captures(template, match)
            == "/C:/Program Files (x86)/App/alice/config.ini"
        )

    def test_parentheses_are_not_capture_groups(self, resolver):
        pattern = resolver._convert_placeholder_to_regex("/C:/Program Files (x86)/<WINDOWS_USERNAME>/f")
        assert not pattern.match("/C:/Program Files x86/alice/f")
        assert pattern.groups == 1

    def test_regex_metacharacters_are_literal(self, resolver):
        template = "/C:/Users/<WINDOWS_USERNAME>/a+b[1]{2}$^.*?|x"
        pattern = resolver._convert_placeholder_to_regex(template)
        assert pattern.match("/C:/Users/bob/a+b[1]{2}$^.*?|x")
        assert not pattern.match("/C:/Users/bob/aab12x")

    def test_full_path_must_match(self, resolver):
        pattern = resolver._convert_placeholder_to_regex("/C:/Users/<WINDOWS_USERNAME>/file.txt")
        assert pattern.match("/C:/Users/bob/file.txt")
        assert not pattern.match("/C:/Users/bob/file.txt.bak")
        assert not pattern.match("/C:/Users/bob/file.txt/extra")

    def test_username_does_not_span_segments(self, resolver):
        pattern = resolver._convert_placeholder_to_regex("/C:/Users/<WINDOWS_USERNAME>/file.txt")
        assert not pattern.match("/C:/Users/bob/sub/file.txt")


class TestCaptureMapping:
    def test_captures_follow_template_order(self, resolver):
        # SID appears before the username here; values must not be swapped
        template = "/D:/<WINDOWS_SECURITY_IDENTIFIER>/<WINDOWS_USERNAME>/key"
        real = f"/D:/{SID}/carol/key"
        match = resolver._convert_placeholder_to_regex(template).match(real)
        assert match is not None
        assert resolver._replace_placeholders_with_captures(template, match) == real

    def test_three_placeholders(self, resolver):
        template = "/C:/Users/<WINDOWS_USERNAME>/<WINDOWS_SECURITY_IDENTIFIER>/k_<WINDOWS_MACHINE_GUID>"
        real = f"/C:/Users/dave/{SID}/k_{GUID}"
        match = resolver._convert_placeholder_to_regex(template).match(real)
        assert match.groups() == ("dave", SID, GUID)
        assert resolver._replace_placeholders_with_captures(template, match) == real

    def test_repeated_placeholder_each_gets_its_own_value(self, resolver):
        template = "/C:/Users/<WINDOWS_USERNAME>/x/<WINDOWS_USERNAME>/y"
        real = "/C:/Users/erin/x/frank/y"
        match = resolver._convert_placeholder_to_regex(template).match(real)
        assert resolver._replace_placeholders_with_captures(template, match) == real

    def test_replace_with_mismatched_match_returns_template(self, resolver):
        template = "/C:/Users/<WINDOWS_USERNAME>/<WINDOWS_USERNAME>/f"
        other = resolver._convert_placeholder_to_regex("/C:/Users/<WINDOWS_USERNAME>/f").match("/C:/Users/bob/f")
        assert resolver._replace_placeholders_with_captures(template, other) == template


class TestRejectedTemplates:
    def test_unknown_angle_tokens_only(self, resolver):
        assert resolver._convert_placeholder_to_regex("/C:/Users/<NOT_A_PLACEHOLDER>/f") is None

    @pytest.mark.parametrize(
        "template",
        [
            "/C:/Users/x<WINDOWS_USERNAME>/f",
            "/C:/Users/<WINDOWS_USERNAME>x/f",
            "/C:/Users/<WINDOWS_USERNAME><WINDOWS_USERNAME>/f",
        ],
    )
    def test_username_not_whole_segment(self, resolver, template):
        assert resolver._convert_placeholder_to_regex(template) is None

    def test_username_bare_template_allowed(self, resolver):
        pattern = resolver._convert_placeholder_to_regex("<WINDOWS_USERNAME>")
        assert pattern.match("bob")
        assert not pattern.match("bob/x")

    def test_too_many_placeholders(self, resolver):
        template = "/" + "/".join(["<WINDOWS_SECURITY_IDENTIFIER>"] * (MAX_PLACEHOLDERS_PER_TEMPLATE + 1))
        assert resolver._convert_placeholder_to_regex(template) is None

    def test_max_placeholders_allowed(self, resolver):
        template = "/" + "/".join(["<WINDOWS_SECURITY_IDENTIFIER>"] * MAX_PLACEHOLDERS_PER_TEMPLATE)
        assert resolver._convert_placeholder_to_regex(template) is not None


class TestReDoS:
    def test_poc_pattern_is_fast(self, resolver):
        template = "/C:/Users/<WINDOWS_USERNAME>/((a+)+)+b/x"
        pattern = resolver._convert_placeholder_to_regex(template)
        assert pattern.groups == 1

        start = time.perf_counter()
        for n in (18, 24, 32, 5000):
            assert pattern.match("/C:/Users/bob/" + "a" * n) is None
        assert time.perf_counter() - start < 0.1

        # The literal text still matches itself
        match = pattern.match("/C:/Users/bob/((a+)+)+b/x")
        assert resolver._replace_placeholders_with_captures(template, match) == "/C:/Users/bob/((a+)+)+b/x"

    def test_nested_quantifier_payloads_are_fast(self, resolver):
        payloads = ["(a*)*$", "(a|aa)+c", "(.*a){20}", "([a-z]+)*!"]
        start = time.perf_counter()
        for payload in payloads:
            pattern = resolver._convert_placeholder_to_regex(f"/C:/Users/<WINDOWS_USERNAME>/{payload}")
            assert pattern.match("/C:/Users/bob/" + "a" * 5000) is None
        assert time.perf_counter() - start < 0.1

    def test_long_username_segment_is_fast(self, resolver):
        pattern = resolver._convert_placeholder_to_regex("/<WINDOWS_USERNAME>/<WINDOWS_USERNAME>/x")
        start = time.perf_counter()
        assert pattern.match("/" + "a" * 20000 + "/" + "a" * 20000 + "/y") is None
        assert time.perf_counter() - start < 0.1
