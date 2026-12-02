"""Copies of the libs/common modules the CLI needs, so the CLI installs without the server library.

Each file matches its original in libs/common/common/ except that ``from common.X import`` becomes ``from .X import``;
tests/test_shared_copies.py fails when they drift. Edit the original, then copy it here:

    api.py         <- models2/api.py
    env_hints.py   <- env_hints.py
    settings.py    <- settings.py
    log_safety.py  <- log_safety.py
"""
