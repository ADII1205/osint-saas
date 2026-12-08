from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger(__name__)

PROBLEM_MEDIA_TYPE = "application/problem+json"


class Problem(StarletteHTTPException):
    """An RFC 9457 problem detail that serialises consistently across the API.

    Raise this anywhere in the app; the handler below turns it into
    ``application/problem+json`` with a stable shape.
    """

    def __init__(
        self,
        status_code: int,
        title: str,
        detail: str | None = None,
        *,
        type: str = "about:blank",
        headers: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail or title, headers=headers)
        self.title = title
        self.type = type
        self.extra = extra or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "title": self.title,
            "status": self.status_code,
            "detail": self.detail,
        }
        payload.update(self.extra)
        return payload


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(Problem)
    async def _problem(_: Request, exc: Problem) -> JSONResponse:
        return JSONResponse(
            exc.to_dict(),
            status_code=exc.status_code,
            headers=exc.headers,
            media_type=PROBLEM_MEDIA_TYPE,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        problem = Problem(
            exc.status_code,
            title=str(exc.detail) if exc.status_code < 500 else "Internal Server Error",
            detail=None if exc.status_code < 500 else "Something went wrong on our side.",
            headers=dict(exc.headers or {}),
        )
        return JSONResponse(
            problem.to_dict(), status_code=problem.status_code, media_type=PROBLEM_MEDIA_TYPE
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        errors = []
        for error in exc.errors():
            errors.append(
                {
                    "field": ".".join(str(part) for part in error.get("loc", ())[1:]) or "body",
                    "message": error.get("msg", "invalid value"),
                }
            )
        problem = Problem(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Validation failed",
            "One or more fields were invalid.",
            type="https://tracepoint.dev/problems/validation",
            extra={"errors": errors},
        )
        return JSONResponse(
            problem.to_dict(), status_code=problem.status_code, media_type=PROBLEM_MEDIA_TYPE
        )

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error: %s", exc)
        problem = Problem(500, "Internal Server Error", "Something went wrong on our side.")
        return JSONResponse(problem.to_dict(), status_code=500, media_type=PROBLEM_MEDIA_TYPE)
