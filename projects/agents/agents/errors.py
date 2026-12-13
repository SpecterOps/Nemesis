"""Exceptions the runtime's modules share without importing each other (limits.classify reads them)."""


class TransientError(Exception):
    """Something waiting may fix, outside the model call (storage or the database couldn't be read): `transient`."""
