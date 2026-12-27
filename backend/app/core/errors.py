"""One error shape for every failure: `{detail, code, request_id, errors}`."""

from collections.abc import Mapping
from http import HTTPStatus
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

REQUEST_ID_HEADER = "X-Request-ID"


class FieldError(BaseModel):
    loc: list[str | int]
    message: str
    type: str


class ErrorResponse(BaseModel):
    detail: str
    code: str
    request_id: UUID
    errors: list[FieldError]  # empty unless the request failed validation


class ApiError(HTTPException):
    """Raise this from handlers, services and dependencies."""

    def __init__(
        self,
        status_code: int,
        code: str,
        detail: str,
        *,
        errors: list[FieldError] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(status_code, detail, dict(headers) if headers else None)
        self.code = code
        self.errors = errors or []


class NotImplementedYet(ApiError):
    """Phase 0 stub. Every use must be gone when Phase 1 ends."""

    def __init__(self) -> None:
        super().__init__(501, "not_implemented", "Not implemented")


def error_responses(*status_codes: int) -> dict[int | str, dict[str, Any]]:
    """OpenAPI `responses=` entries that document the shared error shape."""
    return {
        status: {"model": ErrorResponse, "description": HTTPStatus(status).phrase}
        for status in status_codes
    }


def get_request_id(request: Request) -> UUID:
    state = request.scope.setdefault("state", {})
    request_id: UUID = state.setdefault("request_id", uuid4())
    return request_id


class ErrorEnvelopeMiddleware:
    """Outermost layer: adds X-Request-ID, and gives 413 responses the shared error shape.

    FastAPI's body limiter sits outside the exception handlers and always answers in plain text,
    so its response can only be replaced from here.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        request_id = str(get_request_id(request))
        replaced = False

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        async def send_enveloped(message: Message) -> None:
            nonlocal replaced
            if message["type"] == "http.response.start" and message["status"] == 413:
                replaced = True
                response = error_response(
                    request, 413, "content_too_large", "The request body is too large", []
                )
                await response(scope, receive, send_with_id)
            elif not replaced:
                await send_with_id(message)

        await self.app(scope, receive, send_enveloped)


def error_response(
    request: Request,
    status_code: int,
    code: str,
    detail: str,
    errors: list[FieldError],
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Build the shared error shape. Middleware uses it, because it cannot raise ApiError."""
    body = ErrorResponse(
        detail=detail, code=code, request_id=get_request_id(request), errors=errors
    )
    return JSONResponse(jsonable_encoder(body), status_code=status_code, headers=headers)


def handle_http_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)  # noqa: S101 - narrows the handler type
    if isinstance(exc, ApiError):
        code, errors = exc.code, exc.errors
    else:
        code, errors = HTTPStatus(exc.status_code).name.lower(), []
    return error_response(request, exc.status_code, code, str(exc.detail), errors, exc.headers)


def _handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)  # noqa: S101 - narrows the handler type
    # Never return `input` or `ctx`: they can repeat a password or an enrolment token.
    errors = [
        FieldError(loc=list(error["loc"]), message=error["msg"], type=error["type"])
        for error in exc.errors()
    ]
    return error_response(request, 422, "validation_error", "The request is not valid", errors)


def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    # Starlette re-raises after this response, so the server still logs the traceback.
    return error_response(request, 500, "internal_error", "Internal server error", [])


def add_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(StarletteHTTPException, handle_http_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(Exception, _handle_unexpected_error)
