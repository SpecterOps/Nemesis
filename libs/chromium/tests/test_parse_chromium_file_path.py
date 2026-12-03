"""Username/browser extraction from Chromium profile paths (audit #120, anchored per #26)."""

import pytest
from chromium.helpers import parse_chromium_file_path

CASES = [
    # Windows, all the path spellings Nemesis sees
    ("C:/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/Login Data", ("alice", "chrome")),
    ("/C:/Users/alice/AppData/Local/Google/Chrome/User Data/Local State", ("alice", "chrome")),
    ("C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History", ("alice", "chrome")),
    ("/C/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cookies", ("alice", "chrome")),
    ("//fileserver/C$/Users/alice/AppData/Local/Google/Chrome/User Data/Local State", ("alice", "chrome")),
    ("/Users/alice/AppData/Local/Google/Chrome/User Data/Local State", ("alice", "chrome")),
    ("C:/Users/bob/AppData/Local/Google/Chrome Beta/User Data/Default/Login Data", ("bob", "chrome-beta")),
    ("C:/Users/bob/AppData/Local/Google/Chrome Dev/User Data/Default/Login Data", ("bob", "chrome-dev")),
    ("C:/Users/bob/AppData/Local/Google/Chrome SxS/User Data/Local State", ("bob", "chrome-canary")),
    ("C:/Users/bob/AppData/Local/Chromium/User Data/Default/Login Data", ("bob", "chromium")),
    ("C:/Users/bob/AppData/Local/Microsoft/Edge/User Data/Profile 1/Network/Cookies", ("bob", "edge")),
    ("C:/Users/bob/AppData/Local/Microsoft/Edge Beta/User Data/Local State", ("bob", "edge-beta")),
    ("C:/Users/bob/AppData/Local/BraveSoftware/Brave-Browser/User Data/Local State", ("bob", "brave")),
    ("C:/Users/bob/AppData/Local/BraveSoftware/Brave-Browser-Nightly/User Data/Local State", ("bob", "brave-nightly")),
    ("C:/Users/bob/AppData/Local/Vivaldi/User Data/Default/Login Data", ("bob", "vivaldi")),
    ("C:/Users/bob/AppData/Roaming/Opera Software/Opera Stable/Login Data", ("bob", "opera")),
    ("C:/Users/bob/AppData/Roaming/Opera Software/Opera Stable/Default/Login Data", ("bob", "opera")),
    ("C:/Users/bob/AppData/Roaming/Opera Software/Opera GX Stable/Local State", ("bob", "opera-gx")),
    (
        "C:/Documents and Settings/old/Local Settings/Application Data/Google/Chrome/User Data/Default/History",
        ("old", "chrome"),
    ),
    # Renamed/backup folders: the user is still known, the browser is not
    ("C:/Users/carol/AppData/Local/Google_old/Chrome/User Data/Default/Login Data", ("carol", "unknown")),
    ("C:/Users/carol/Desktop/chrome-backup/Default/Login Data", ("carol", "unknown")),
    # macOS
    ("/Users/dave/Library/Application Support/Google/Chrome/Default/Login Data", ("dave", "chrome")),
    ("/Users/dave/Library/Application Support/Google/Chrome Canary/Local State", ("dave", "chrome-canary")),
    ("/Users/dave/Library/Application Support/Microsoft Edge/Default/Cookies", ("dave", "edge")),
    ("/Users/dave/Library/Application Support/BraveSoftware/Brave-Browser/Local State", ("dave", "brave")),
    ("/Users/dave/Library/Application Support/com.operasoftware.OperaGX/Login Data", ("dave", "opera-gx")),
    ("/Users/dave/Library/Application Support/Chromium/Default/History", ("dave", "chromium")),
    ("/Users/dave/Library/Application Support/Google_old/Chrome/Default/History", ("dave", "unknown")),
    # Linux
    ("/home/erin/.config/google-chrome/Default/Login Data", ("erin", "chrome")),
    ("/home/erin/.config/google-chrome-beta/Local State", ("erin", "chrome-beta")),
    ("/home/erin/.config/google-chrome-unstable/Local State", ("erin", "chrome-dev")),
    ("/home/erin/.config/chromium/Default/Cookies", ("erin", "chromium")),
    ("/home/erin/snap/chromium/common/chromium/Default/Cookies", ("erin", "chromium")),
    ("/home/erin/.var/app/com.google.Chrome/config/google-chrome/Local State", ("erin", "chrome")),
    ("/home/erin/.config/BraveSoftware/Brave-Browser/Default/History", ("erin", "brave")),
    ("/home/erin/.config/microsoft-edge/Default/History", ("erin", "edge")),
    ("/home/erin/.config/opera/Login Data", ("erin", "opera")),
    ("/home/erin/.config/vivaldi/Default/Login Data", ("erin", "vivaldi")),
    ("/root/.config/google-chrome/Default/Login Data", ("root", "chrome")),
    ("/home/erin/backup/google-chrome/Default/Login Data", ("erin", "unknown")),
]

UNATTRIBUTED = [
    "",
    "Login Data",
    "/tmp/Login Data",
    "D:/loot/Default/Login Data",
    # A profile nested in another directory or archive is not attributed to the nested user (#26)
    "D:/cases/Users/admin/AppData/Local/Google/Chrome/User Data/Local State",
    "/var/backups/home/erin/.config/google-chrome/Local State",
]


@pytest.mark.parametrize(("path", "expected"), CASES, ids=[c[0] for c in CASES])
def test_known_layouts(path, expected):
    assert parse_chromium_file_path(path) == expected


@pytest.mark.parametrize("path", UNATTRIBUTED)
def test_unattributed_paths(path):
    assert parse_chromium_file_path(path) == (None, "unknown")


def test_nested_profile_belongs_to_the_outer_user():
    path = "C:/Users/attacker/Downloads/evil.zip/Users/admin/AppData/Local/Google/Chrome/User Data/Local State"
    assert parse_chromium_file_path(path) == ("attacker", "unknown")


def test_none_path():
    assert parse_chromium_file_path(None) == (None, "unknown")
