"""The enrichment modules' settings (environment variables), one section per module, read when that module is
imported (isolation's when a pool is created). ModuleSettings combines them, for the service's startup check, hints
and the drift test (common/settings_contract.py)."""

from typing import Annotated

from common.settings import PositiveInt, ServiceSettings
from pydantic import Field

PositiveFloat = Annotated[float, Field(gt=0)]
GiB, MiB = 1024**3, 1024**2


class PiiSettings(ServiceSettings):
    enable_pii_detection: bool = False  # must be enabled explicitly
    pii_detection_threshold: Annotated[float, Field(ge=0, le=1)] = 0.7  # minimum confidence score
    # spaCy needs about 1 GB per 100k characters for NER, so files are analyzed in chunks of this many characters
    pii_chunk_chars: PositiveInt = 100_000


class IsolationSettings(ServiceSettings):
    isolated_parser_workers: PositiveInt = 3  # worker processes running calls at the same time
    isolated_parser_max_calls: PositiveInt = 200  # calls a worker runs before it is replaced
    # Hard address-space limit of a worker; a call may use its memory_limit on top of what the worker maps, up to this
    isolated_parser_max_memory_bytes: PositiveInt = 4 * GiB
    # A worker whose resident memory is above this after a call is replaced rather than kept idle
    isolated_parser_max_idle_rss_bytes: PositiveInt = 512 * MiB


class LsassSettings(ServiceSettings):
    lsass_dump_max_file_size: PositiveInt = 100 * MiB  # dumps larger than this are not parsed
    lsass_parse_timeout_seconds: PositiveFloat = 150  # keep below ENRICHMENT_MODULE_TIMEOUT_SECONDS
    lsass_parse_memory_limit_bytes: PositiveInt = 3 * GiB


class CertificateSettings(ServiceSettings):
    certificate_max_file_size: PositiveInt = 5 * MiB
    # Password attempts are skipped when a file asks for more KDF work than this
    certificate_max_kdf_iterations: PositiveInt = 1_000_000
    certificate_max_scrypt_work: PositiveInt = 2**20  # scrypt N*r*p
    certificate_parse_timeout_seconds: PositiveFloat = 60


class OfficeSettings(ServiceSettings):
    office_parse_timeout_seconds: PositiveFloat = 120
    office_parse_memory_limit_bytes: PositiveInt = 1 * GiB


class RegistrySettings(ServiceSettings):
    registry_parse_timeout_seconds: PositiveFloat = 40
    registry_parse_memory_limit_bytes: PositiveInt = 2 * GiB  # regipy reads the whole hive into memory


class PdfSettings(ServiceSettings):
    pdf_parse_timeout_seconds: PositiveFloat = 60
    pdf_parse_memory_limit_bytes: PositiveInt = 2 * GiB


class YaraSettings(ServiceSettings):
    yara_rules_folder_path: str = "/yara_rules/"
    # Occurrences yara-x records per string while scanning (bounds the scan's memory)
    yara_max_matches_per_pattern: PositiveInt = 10_000


class PeSettings(ServiceSettings):
    pydecipher_timeout_seconds: PositiveFloat = 300


class ModuleSettings(
    PiiSettings,
    IsolationSettings,
    LsassSettings,
    CertificateSettings,
    OfficeSettings,
    RegistrySettings,
    PdfSettings,
    YaraSettings,
    PeSettings,
):
    """Every enrichment-module setting (checked together at file-enrichment's startup)."""
