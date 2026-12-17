import pytest
from common.container_paths import (
    CONTAINER_MARKER,
    CONTAINER_SEPARATOR,
    container_contents_path,
    join_container_path,
    split_container_path,
)


def test_separator_and_marker():
    assert CONTAINER_SEPARATOR == "!/"
    assert CONTAINER_MARKER == "!"


@pytest.mark.parametrize(
    ("container", "member", "expected"),
    [
        ("/C:/collect.zip", "Users/bob/a.txt", "/C:/collect.zip!/Users/bob/a.txt"),
        ("C:/collect.zip/", "/a.txt", "C:/collect.zip!/a.txt"),  # stray slashes on either side
        ("/x/outer.zip!/inner.7z", "f.txt", "/x/outer.zip!/inner.7z!/f.txt"),
    ],
)
def test_join(container, member, expected):
    assert join_container_path(container, member) == expected


@pytest.mark.parametrize(("container", "member"), [("", "a"), ("/", "a"), ("/c.zip", ""), ("/c.zip", "/")])
def test_join_needs_both_parts(container, member):
    with pytest.raises(ValueError):
        join_container_path(container, member)


def test_contents_path():
    assert container_contents_path("/C:/collect.zip") == "/C:/collect.zip!"
    with pytest.raises(ValueError):
        container_contents_path("/")


@pytest.mark.parametrize(
    ("path", "containers", "inner"),
    [
        ("/C:/Users/a.txt", (), "/C:/Users/a.txt"),
        ("/C:/collect.zip!/Users/a.txt", ("/C:/collect.zip",), "Users/a.txt"),
        (
            "/C:/outer.zip!/inner.7z!/dir/f.txt",
            ("/C:/outer.zip", "/C:/outer.zip!/inner.7z"),
            "dir/f.txt",
        ),
        ("/C:/wow!", (), "/C:/wow!"),  # a name ending in "!" with nothing below it
    ],
)
def test_split(path, containers, inner):
    assert split_container_path(path) == (containers, inner)


def test_split_round_trips_join():
    path = join_container_path(join_container_path("/C:/outer.zip", "inner.7z"), "dir/f.txt")
    containers, inner = split_container_path(path)
    assert join_container_path(containers[-1], inner) == path


def test_split_cannot_tell_a_real_bang_folder_from_a_container():
    # Inherent: "!/" is also a folder whose name ends in "!" (lineage comes from originating_container_id instead)
    assert split_container_path("/C:/a.zip!/wow!/x.txt") == (("/C:/a.zip", "/C:/a.zip!/wow"), "x.txt")
