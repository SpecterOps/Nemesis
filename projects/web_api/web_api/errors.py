"""Errors whose message is for people, with the raw cause kept as details the web interface shows on request."""

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse


class ServiceError(HTTPException):
    """An HTTP error answered as {"detail": what went wrong in plain words, "details": the underlying error}."""

    def __init__(self, status_code: int, detail: str, details: str | None = None) -> None:
        super().__init__(status_code=status_code, detail=detail)
        self.details = details


async def _service_error_response(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ServiceError)
    return JSONResponse({"detail": exc.detail, "details": exc.details}, status_code=exc.status_code)


def add_service_error_handler(app: FastAPI) -> None:
    app.add_exception_handler(ServiceError, _service_error_response)
