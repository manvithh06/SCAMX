"""Consistent error types and handlers.

Every error leaving the API has the shape:
    {"error": {"code": str, "message": str, "details": object | None}}
"""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException


class ScamxError(Exception):
    """Base class for expected, client-reportable application errors."""

    code = "internal_error"
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    message = "An unexpected error occurred."

    def __init__(self, message: str | None = None, details: Any = None) -> None:
        self.message = message or self.message
        self.details = details
        super().__init__(self.message)


class ValidationError(ScamxError):
    code = "validation_error"
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    message = "The submitted input is invalid."


class NotFoundError(ScamxError):
    code = "not_found"
    status_code = status.HTTP_404_NOT_FOUND
    message = "The requested resource does not exist."


class AuthenticationError(ScamxError):
    code = "unauthorized"
    status_code = status.HTTP_401_UNAUTHORIZED
    message = "A valid credential is required for this operation."


class ConflictError(ScamxError):
    code = "conflict"
    status_code = status.HTTP_409_CONFLICT
    message = "The request conflicts with the current state of the resource."


class PayloadTooLargeError(ScamxError):
    code = "payload_too_large"
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    message = "The submitted payload exceeds the configured limit."


class UnsupportedMediaError(ScamxError):
    code = "unsupported_media_type"
    status_code = status.HTTP_415_UNSUPPORTED_MEDIA_TYPE
    message = "The submitted file type is not supported."


class CapabilityUnavailableError(ScamxError):
    """A feature is genuinely unavailable (e.g. OCR not installed).

    Returned as 503 so clients can distinguish "not configured here" from
    "your input was wrong".
    """

    code = "capability_unavailable"
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    message = "This capability is not available in the current deployment."


def _payload(code: str, message: str, details: Any = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "details": details}}


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ScamxError)
    async def _scamx(_: Request, exc: ScamxError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_payload(exc.code, exc.message, exc.details),
        )

    @app.exception_handler(RequestValidationError)
    async def _request_validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Surface field errors without echoing the raw submitted values back,
        # which could contain untrusted content.
        details = [
            {"loc": list(e.get("loc", [])), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=_payload("validation_error", "Request validation failed.", details),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {
            401: "unauthorized",
            404: "not_found",
            405: "method_not_allowed",
            413: "payload_too_large",
            429: "rate_limited",
        }.get(exc.status_code, "http_error")
        return JSONResponse(
            status_code=exc.status_code,
            content=_payload(code, str(exc.detail)),
        )
