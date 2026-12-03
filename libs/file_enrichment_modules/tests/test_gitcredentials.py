"""git-credential-store parsing (audit #115). All inputs are synthetic."""

import pytest
from file_enrichment_modules.gitcredentials.analyzer import GitCredentialsParser


@pytest.fixture
def parser():
    return GitCredentialsParser.__new__(GitCredentialsParser)


def test_percent_encoded_user_and_password_are_decoded(parser):
    [cred] = parser._parse_credentials("https://me%40corp.example:p%40ss%3Aw%2Frd%25@git.example.com\n")
    assert cred["username"] == "me@corp.example"
    assert cred["token"] == "p@ss:w/rd%"
    assert cred["target_server"] == "git.example.com"
    assert cred["target_url"] == "git.example.com"


@pytest.mark.parametrize("scheme", ["http", "https", "ssh", "git"])
def test_any_scheme(parser, scheme):
    [cred] = parser._parse_credentials(f"{scheme}://user:tok@host.example/org/repo.git")
    assert cred["scheme"] == scheme
    assert cred["target_url"] == "host.example/org/repo.git"


def test_port_and_case_are_kept(parser):
    [cred] = parser._parse_credentials("http://u:t@Git.Example:8080/path")
    assert cred["target_server"] == "Git.Example:8080"


def test_multiple_lines_comments_and_blanks(parser):
    content = "# comment\n\nhttps://a:1@one.example\n  https://b:2@two.example/x  \n"
    assert [(c["username"], c["token"]) for c in parser._parse_credentials(content)] == [("a", "1"), ("b", "2")]


@pytest.mark.parametrize(
    "line",
    [
        "https://github.com/org/repo",  # no credentials
        "https://useronly@github.com",  # no password
        "not a url",
        "user:pass@host",  # no scheme
        "https://u:p@",  # no host
        "http://[::1:u:p@host",  # invalid URL
    ],
)
def test_lines_without_credentials_are_skipped(parser, line):
    assert parser._parse_credentials(line) == []


def test_empty_password_is_kept(parser):
    [cred] = parser._parse_credentials("https://user:@host.example")
    assert cred["token"] == ""
