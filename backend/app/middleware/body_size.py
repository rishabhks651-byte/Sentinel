from __future__ import annotations

import logging
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse

from app.core.config import settings

logger = logging.getLogger(__name__)


class RequestBodySizeMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.max_size = settings.MAX_REQUEST_BODY_SIZE

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > self.max_size:
                    logger.warning("Request body too large", extra={"path": request.url.path, "size": content_length})
                    return PlainTextResponse("Request body too large", status_code=413)
            except ValueError:
                pass
        else:
            body = await request.body()
            if len(body) > self.max_size:
                logger.warning("Request body too large (chunked)", extra={"path": request.url.path, "size": len(body)})
                return PlainTextResponse("Request body too large", status_code=413)
            request._body = body
        return await call_next(request)
