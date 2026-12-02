"""nemesis_dpapi's settings (environment variables), read when its modules are imported."""

from typing import Annotated

from common.settings import PositiveInt, ServiceSettings
from pydantic import Field


class DpapiSettings(ServiceSettings):
    dpapi_decrypt_workers: PositiveInt = 2
    dpapi_decrypt_timeout_seconds: Annotated[float, Field(gt=0)] = 60
    # PBKDF2 iterations of a masterkey (read from the untrusted file; impacket derives in pure Python, so a huge count
    # pins a CPU for hours)
    dpapi_max_masterkey_iterations: PositiveInt = 100_000
