"""search_content on a real PostgreSQL: words inside XML/HTML tags are searchable, and each hit's offset is where its
match is, usable as read_file's offset as it stands.

The files here are added to the two seeded projects (mcp_pg.py) by this module only, and removed with them. Their
words are their own (no other seeded text has them), so each search returns just these files.

Skipped unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (mcp_pg.py says how). A database
built from an older schema (whose content_vector does not turn < and > into spaces) fails the first test here.
"""

import re
import uuid
from datetime import timedelta

import mcp_pg
import psycopg
import pytest
from mcp_pg import OWNER_URL, T0, needs_postgres

pytestmark = needs_postgres

TOMCAT = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<tomcat-users>\n'
    '  <role rolename="manager-gui"/>\n'
    '  <user username="tomcatadmin" password="s3cretpw" roles="manager-gui"/>\n'
    "</tomcat-users>\n"
)
FILLER = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. "  # 57 characters, none of the words searched for
DEEP = FILLER * 1500 + "the deepneedle is here " + FILLER * 200  # match at 85,500 in a 97,000-character chunk
SECOND = [FILLER * 1000, FILLER * 700 + "then secondneedle again " + FILLER * 10]
MULTI = FILLER * 300 + "first multiaaa sits apart, " + FILLER * 3 + "then multibbb. " + FILLER * 50
PHRASE = FILLER * 200 + "phrasebbb alone. " + FILLER * 5 + "phraseaaa phrasebbb together. " + FILLER * 5
ORTEXT = FILLER * 120 + "only oronlyword shows up. " + FILLER * 20
ANGLES = "if a<b and c>d then " * 400 + "<x>anglewordx</x> after"
META = FILLER * 50 + "regex a.b* value, (parenword) and back\\slash then done " + FILLER
# One word in each of four chunks of different lengths (multi-byte characters in two): one page holds a hit per chunk
SPREAD = [
    "spreadneedle first. " + FILLER * 3,
    "naïve ✓ " * 50 + "x spreadneedle second " + FILLER * 20,
    FILLER * 400 + "then spreadneedle third",
    "🙂 " * 30 + FILLER * 2 + " spreadneedle fourth ✓",
]
TRAP = "subtrapword trapwords x trapword end"  # trapword inside longer words before the word itself


def joined(prefix: str, count: int, sep: str) -> str:
    """COUNT distinct letters-only words starting with PREFIX, joined by SEP."""
    return sep.join(f"{prefix}{chr(97 + i % 26)}{chr(97 + i // 26)}" for i in range(count))


# The text parser splits words at _ (managed_user_id is the words managed, user and id), so a match can sit right
# next to a _, and so can the first or last word of a snippet
JSON_USER = '{"ephemeral":false,"managed_user_id":"","x":1}'
DDL_USER = (
    "CREATE TABLE logins (blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, "
    "times_used INTEGER, form_data_" + joined("more", 60, "_")
)
TAIL = joined("lead", 60, " ") + " by_tailneedle_x " + joined("mid", 5, " ") + "_" + joined("more", 60, "_")
HEAD = joined("prefix", 60, "_") + "_" + joined("mid", 5, " ") + " x_headneedle_id " + joined("trail", 60, " ")
FALLBACK_USER = "«quoted» then a_user_b here"  # its own « » keep the snippet from being found as it is
UNICODE = "naïve café ✓ 🙂 Ünïcödé € 𝄞 " * 300 + "Ünïcödéword ends. ✓"
GUILLEMETS = "«quoted» " * 50 + FILLER * 20 + "guillemetword «here» and " + FILLER
CHUNK = 20_000  # read_file's default length (8,000) is less than a chunk
# For pattern searches: about 100,000 characters in five chunks, Windows line ends, multi-byte characters on every
# line, and a planted line every 400
LOGTEXT = "".join(
    f"2026-03-0{1 + i % 9} 10:{i % 60:02d} host=web{i % 3} acct=ü{i % 5} "
    f"{'patternneedle=XYZ' + str(i) if i % 400 == 5 else 'fine'} ✓\r\n"
    for i in range(2000)
)


def chunked(text: str) -> list[str]:
    return [text[i : i + CHUNK] for i in range(0, len(text), CHUNK)]


FILES = {
    "tomcat": [TOMCAT],
    "deep": [DEEP],
    "second": SECOND,
    "multi": [MULTI],
    "phrase": [PHRASE],
    "or": [ORTEXT],
    "angles": [ANGLES],
    "meta": [META],
    "unicode": chunked(UNICODE),
    "guillemets": [GUILLEMETS],
    "spread": SPREAD,
    "trap": [TRAP],
    "json_user": [JSON_USER],
    "ddl_user": [DDL_USER],
    "tail": [TAIL],
    "head": [HEAD],
    "fallback_user": [FALLBACK_USER],
    "log": chunked(LOGTEXT),
}


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        with psycopg.connect(OWNER_URL, autocommit=True) as owner:
            for project in h.world.projects:
                for n, (key, chunks) in enumerate(FILES.items()):
                    oid = uuid.uuid4()
                    path = f"/C:/{project.mark}/content/{key}.txt"
                    owner.execute(
                        "INSERT INTO files_enriched (object_id, agent_id, source, project_id, timestamp, path,"
                        " file_name, extension, size, magic_type, mime_type, is_plaintext, is_container, hashes) VALUES"
                        " (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'ASCII text', %s, TRUE, FALSE, '{}')",
                        (
                            oid, "agent-content", project.s1, project.id, T0 + timedelta(hours=20, minutes=n),
                            path, f"{key}.txt", ".txt", sum(len(c) for c in chunks),
                            "text/plain",
                        ),
                    )  # fmt: skip
                    for number, text in enumerate(chunks):
                        owner.execute(
                            "INSERT INTO plaintext_content (object_id, chunk_number, content) VALUES (%s, %s, %s)",
                            (oid, number, text),
                        )
                    project.files[f"content_{key}"] = mcp_pg.File(
                        f"content_{key}", oid, project.s1, path, ".txt", "text/plain", 0, T0
                    )
                    project.chunks[f"content_{key}"] = chunks
        yield h  # the harness removes every file of its projects, these included


def search(pg, query, who="a"):
    return pg.ok(who, "search_content", query=query, limit=200).rows


def one_hit(pg, query, key, who="a"):
    rows = search(pg, query, who)
    project = pg.world.a if who == "a" else pg.world.b
    assert [r["object_id"] for r in rows] == [project.oid(f"content_{key}")], rows
    return rows[0]


def text_of(pg, key, who="a") -> str:
    project = pg.world.a if who == "a" else pg.world.b
    return "".join(project.chunks[f"content_{key}"])


def read_at(pg, row, length=60, who="a", object_id=None) -> str:
    """What read_file returns from the hit's offset, as an agent would ask for it."""
    out = pg.ok(who, "read_file", object_id=object_id or row["object_id"], offset=row["offset"], length=length)
    assert out.meta["offset"] == str(row["offset"])
    return out.data


# --- words inside tags -----------------------------------------------------------------------------------------------


def test_the_database_indexes_text_with_angle_brackets_as_spaces():
    """content_vector's expression is the new schema's (a database built from an older one fails here, not later)."""
    with psycopg.connect(OWNER_URL) as conn:
        expr = conn.execute(
            "SELECT pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d JOIN pg_attribute a "
            "ON a.attrelid = d.adrelid AND a.attnum = d.adnum "
            "WHERE d.adrelid = 'plaintext_content'::regclass AND a.attname = 'content_vector'"
        ).fetchone()[0]
    assert expr == "to_tsvector('simple'::regconfig, translate(content, '<>'::text, '  '::text))"


def test_an_attribute_value_is_found_highlighted_and_located(pg):
    row = one_hit(pg, "tomcatadmin", "tomcat")
    assert "«tomcatadmin»" in row["snippet"]
    assert "<" not in row["snippet"] and ">" not in row["snippet"]  # shown as spaces, like the index reads them
    assert row["offset"] == TOMCAT.index("tomcatadmin")
    assert read_at(pg, row).startswith('tomcatadmin" password="s3cretpw"')  # read_file returns the real < and >
    assert one_hit(pg, "s3cretpw", "tomcat")["offset"] == TOMCAT.index("s3cretpw")


def test_tag_and_attribute_names_are_words_too(pg):
    row = one_hit(pg, "rolename", "tomcat")
    assert "«rolename»" in row["snippet"] and row["offset"] == TOMCAT.index("rolename")
    # A word that is only a tag's name: the shown match is its first occurrence
    row = one_hit(pg, "tomcat-users", "tomcat")
    assert row["offset"] == TOMCAT.index("tomcat-users") and read_at(pg, row).startswith("tomcat-users>")


def test_ordinary_text_is_still_found(pg):
    row = one_hit(pg, "deepneedle", "deep")
    assert "«deepneedle»" in row["snippet"]


def test_text_with_angle_brackets_keeps_its_positions(pg):
    row = one_hit(pg, "anglewordx", "angles")
    assert row["offset"] == ANGLES.index("anglewordx") and read_at(pg, row).startswith("anglewordx</x> after")
    # "a<b" reads as the words a and b: found as words, at the first place they occur
    row = one_hit(pg, '"a b and c"', "angles")
    assert row["offset"] % 20 == 3 and read_at(pg, row, 9) == "a<b and c"  # one of its 400 repeats


# --- where the match is ----------------------------------------------------------------------------------------------


def test_the_offset_of_a_match_deep_in_a_large_chunk(pg):
    row = one_hit(pg, "deepneedle", "deep")
    assert row["chunk_number"] == 0 and row["offset"] == DEEP.index("deepneedle") > 80_000
    assert read_at(pg, row).startswith("deepneedle is here")


def test_the_offset_of_a_match_in_a_second_chunk_counts_the_first(pg):
    row = one_hit(pg, "secondneedle", "second")
    assert row["chunk_number"] == 1
    assert row["offset"] == len(SECOND[0]) + SECOND[1].index("secondneedle")
    assert read_at(pg, row).startswith("secondneedle again")


def test_the_offsets_of_several_hits_of_one_file_in_one_page_each_count_the_chunks_before_them(pg):
    rows = sorted(search(pg, "spreadneedle"), key=lambda r: r["chunk_number"])  # a file's chunks come last first
    assert [r["chunk_number"] for r in rows] == [0, 1, 2, 3], rows
    before = 0
    for number, row in enumerate(rows):
        assert row["offset"] == before + SPREAD[number].index("spreadneedle"), (number, row)
        assert read_at(pg, row).startswith("spreadneedle")
        before += len(SPREAD[number])


def test_the_offset_of_a_multi_word_query_is_its_first_shown_word(pg):
    row = one_hit(pg, "multibbb multiaaa", "multi")
    assert "«multiaaa»" in row["snippet"] and "«multibbb»" in row["snippet"]
    assert row["offset"] == MULTI.index("multiaaa") and read_at(pg, row).startswith("multiaaa sits apart")


def test_the_offset_of_a_phrase_is_the_phrase_not_an_earlier_lone_word(pg):
    row = one_hit(pg, '"phraseaaa phrasebbb"', "phrase")
    assert row["offset"] == PHRASE.index("phraseaaa phrasebbb") > PHRASE.index("phrasebbb")
    assert read_at(pg, row).startswith("phraseaaa phrasebbb together")


def test_the_offset_of_an_or_query_is_the_word_that_matched(pg):
    row = one_hit(pg, "nosuchwordanywhere OR oronlyword", "or")
    assert row["offset"] == ORTEXT.index("oronlyword") and read_at(pg, row).startswith("oronlyword shows up")
    row = one_hit(pg, "oronlyword -nosuchwordanywhere", "or")
    assert row["offset"] == ORTEXT.index("oronlyword")


def test_regex_metacharacters_in_the_query_are_plain_text(pg):
    row = one_hit(pg, "a.b*", "meta")  # the parser reads a.b (a host name); the * is dropped
    assert row["offset"] == META.index("a.b* value") and read_at(pg, row).startswith("a.b* value")
    row = one_hit(pg, "(parenword)", "meta")
    assert row["offset"] == META.index("parenword") and read_at(pg, row).startswith("parenword)")
    # back and slash are words of the seed's own files as well
    row = next(r for r in search(pg, "back\\slash") if r["object_id"] == pg.world.a.oid("content_meta"))
    assert row["offset"] == META.index("back\\slash") and read_at(pg, row).startswith("back\\slash then")
    for query in ("(", "\\", ".*", "[", "a|b("):  # no words at all, or none in these files: no hits, no error
        rows = search(pg, query)
        assert all(r["object_id"] != pg.world.a.oid("content_meta") for r in rows), query


def test_offsets_count_characters_not_bytes(pg):
    row = one_hit(pg, "ünïcödéword", "unicode")  # case-insensitive, after 300 runs of multi-byte characters
    assert row["offset"] == UNICODE.index("Ünïcödéword") and row["chunk_number"] == len(chunked(UNICODE)) - 1
    assert read_at(pg, row).startswith("Ünïcödéword ends.")


def test_text_that_has_guillemets_of_its_own_still_locates_the_match(pg):
    """The snippet's « » can't be told from the text's own: the position falls back to the first whole-word
    occurrence of a query word, which here is the match itself."""
    row = one_hit(pg, "guillemetword", "guillemets")
    assert row["offset"] == GUILLEMETS.index("guillemetword") and read_at(pg, row).startswith("guillemetword «here»")


def test_a_word_inside_a_longer_word_is_not_taken_for_the_match(pg):
    """In a text this short the snippet is the matched word alone, and the plain text 'trapword' first occurs inside
    'subtrapword': only a whole word counts."""
    row = one_hit(pg, "trapword", "trap")
    assert row["offset"] == TRAP.index(" trapword ") + 1 and read_at(pg, row) == "trapword end"


def test_the_offset_works_through_the_original_document_too(pg):
    """A hit in extracted text names the original; read_file on the original follows the transform to the same
    text, so the offset holds there as well."""
    A = pg.world.a
    row = search(pg, "zeppelin")[0]
    chunks = A.chunks["extracted"]
    assert row["offset"] == len(chunks[0]) + chunks[1].index("zeppelin")
    assert read_at(pg, row).startswith("zeppelin end.")
    assert read_at(pg, row, object_id=row["original_object_id"]).startswith("zeppelin end.")


def hit_in(pg, query, key):
    """The hit in this module's file KEY, among the hits of a word other files have too."""
    rows = [r for r in search(pg, query) if r["object_id"] == pg.world.a.oid(f"content_{key}")]
    assert len(rows) == 1, rows
    return rows[0]


def plain(snippet: str) -> str:
    return snippet.replace("«", "").replace("»", "")


@pytest.mark.parametrize(
    ("key", "text", "before"),
    [("json_user", JSON_USER, "managed_"), ("ddl_user", DDL_USER, "blacklisted_by_")],
)
def test_a_word_joined_by_underscores_is_located(pg, key, text, before):
    row = hit_in(pg, "user", key)
    assert "«user»" in row["snippet"]
    assert row["offset"] == text.index(before + "user") + len(before)
    assert read_at(pg, row).startswith(text[row["offset"] :][:20]) and read_at(pg, row).startswith("user")


def test_a_snippet_whose_last_word_is_followed_by_an_underscore(pg):
    row = one_hit(pg, "tailneedle", "tail")
    shown = plain(row["snippet"])
    assert TAIL[TAIL.index(shown) + len(shown)] == "_"  # the case: the snippet ends next to a _
    assert row["offset"] == TAIL.index("tailneedle") and read_at(pg, row).startswith("tailneedle_x")


def test_a_snippet_whose_first_word_is_preceded_by_an_underscore(pg):
    row = one_hit(pg, "headneedle", "head")
    shown = plain(row["snippet"])
    assert HEAD[HEAD.index(shown) - 1] == "_"  # the case: the snippet starts next to a _
    assert row["offset"] == HEAD.index("headneedle") and read_at(pg, row).startswith("headneedle_id")


def test_the_fallback_finds_a_word_joined_by_underscores(pg):
    row = hit_in(pg, "user", "fallback_user")
    assert plain(row["snippet"]) not in FALLBACK_USER  # the snippet route can't work here
    assert row["offset"] == FALLBACK_USER.index("user") and read_at(pg, row).startswith("user_b here")


# --- row-level security ----------------------------------------------------------------------------------------------


def test_each_caller_finds_only_their_own_projects_copy(pg):
    for who in ("a", "b"):
        row = one_hit(pg, "tomcatadmin", "tomcat", who=who)
        assert read_at(pg, row, who=who).startswith("tomcatadmin")
    assert search(pg, "tomcatadmin", who="out") == []
    # The other project's copy, by its ID: not found
    out = pg.call("a", "read_file", object_id=pg.world.b.oid("content_tomcat"), offset=0)
    assert out.error and "File not found" in out.text


# --- a pattern in one file -------------------------------------------------------------------------------------------

NEEDLES = [m.start() for m in re.finditer(r"patternneedle=XYZ\d+", LOGTEXT)]


def in_log(pg, who="a", owner="a", **arguments):
    project = pg.world.a if owner == "a" else pg.world.b
    return pg.call(who, "search_content", object_id=project.oid("content_log"), **arguments)


def hits(out) -> list[tuple[int, int]]:
    """(line number, first offset) of each matching line in a pattern result."""
    return [(int(m.group(1)), int(m.group(2))) for m in re.finditer(r"^(\d+):(\d+)[,:]", out.data, re.M)]


def test_a_pattern_finds_lines_across_chunks_at_offsets_read_file_takes(pg):
    assert len(chunked(LOGTEXT)) == 5
    out = in_log(pg, pattern=r"patternneedle=XYZ\d+ ✓$", limit=200)  # $ before the \r\n
    assert not out.error, out.text
    assert [h[1] for h in hits(out)] == NEEDLES
    assert [h[0] for h in hits(out)] == [LOGTEXT.count("\n", 0, o) + 1 for o in NEEDLES]
    assert out.meta["total_length"] == str(len(LOGTEXT)) and out.meta["lines_scanned"] == "2000"
    for offset in NEEDLES:
        read = pg.ok("a", "read_file", object_id=pg.world.a.oid("content_log"), offset=offset, length=17)
        assert read.data == "patternneedle=XYZ"


def test_a_pattern_pages_with_next_offset_from_the_middle_of_the_file(pg):
    first = in_log(pg, pattern="patternneedle", limit=2)
    assert [h[1] for h in hits(first)] == NEEDLES[:2] and int(first.meta["next_offset"]) == NEEDLES[2]
    rest = in_log(pg, pattern="patternneedle", limit=200, offset=int(first.meta["next_offset"]))
    assert [h[1] for h in hits(rest)] == NEEDLES[2:]
    assert [h[0] for h in hits(rest)] == [LOGTEXT.count("\n", 0, o) + 1 for o in NEEDLES[2:]]
    assert "next_offset" not in rest.meta


def test_a_pattern_counts_distinct_matches_with_ignore_case(pg):
    out = in_log(pg, pattern=r"HOST=(WEB\d)", ignore_case=True, group_by=["match"])
    assert not out.error, out.text
    assert out.rows == [
        {"match": "web0", "count": 667},
        {"match": "web1", "count": 667},
        {"match": "web2", "count": 666},
    ]
    assert in_log(pg, pattern=r"HOST=(WEB\d)", group_by=["match"]).meta["matches"] == "0"


def test_a_word_query_limited_to_one_file(pg):
    out = in_log(pg, query="patternneedle", limit=200)
    assert {r["object_id"] for r in out.rows} == {pg.world.a.oid("content_log")}


def test_a_pattern_in_another_projects_file_is_not_found_like_read_file(pg):
    for who in ("a", "out"):
        out = in_log(pg, who=who, owner="b", pattern="patternneedle")
        read = pg.call(who, "read_file", object_id=pg.world.b.oid("content_log"))
        assert out.error and read.error and out.text == read.text and "File not found" in out.text
    assert not in_log(pg, who="b", owner="b", pattern="patternneedle").error
