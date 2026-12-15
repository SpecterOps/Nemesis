# Parsing XML

Every XML document Nemesis parses comes from a collected file, so treat it as hostile.

## Use defusedxml

Parse with `defusedxml`, never the standard library's parsers (ruff rules `S313`-`S319` flag them; do not add
`# noqa` for those rules) or `lxml`.

```python
import xml.etree.ElementTree as ET  # types and ParseError only

import defusedxml.ElementTree as SafeET
from defusedxml import DefusedXmlException

try:
    root = SafeET.fromstring(content)
except (ET.ParseError, DefusedXmlException):
    return None
```

A third-party library that parses a collected file's XML with the standard library gets defusedxml's function in its
place, with a test that an entity is refused (see `msoffcrypto` and `oletools` in `office_doc/parsing.py`).

For a custom tree builder or incremental parsing, use `defusedxml.ElementTree.DefusedXMLParser(target=...)` (see
`mremoteng/analyzer.py` in `libs/file_enrichment_modules`).

## Attacks to consider

- **Entity expansion** ("billion laughs") and **external entities or DTDs** (local file reads, network requests):
  defusedxml refuses both. Pass `forbid_dtd=True` when the format never has a DOCTYPE.
- **Size**: defusedxml sets no limits. Cap the bytes read before parsing; cap elements, field lengths and output where
  a file can be large.
- **Zip members**: an XML part of a zip is small compressed and large decompressed. Check `ZipInfo.file_size` before
  reading it, and never hand a zip from a collected file to a library that reads its parts whole.
- **Work per element**: keep it constant (a set, not a list scan, to drop duplicates); a file under the size cap can
  still hold tens of thousands of elements.
- **Deep nesting**: walk the tree with a loop and a stack, not recursion.
- **Values from the file are data**: bound them, and never let them render as markdown or HTML or reach a query, path
  or command unescaped.
- **Nested XML** (decrypted, decoded or embedded in another format) goes through the same parser and limits.

Test the refusal: a document with a DOCTYPE and an entity must produce no result.
