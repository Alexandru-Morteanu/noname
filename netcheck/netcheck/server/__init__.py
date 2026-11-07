"""Local JSON API over `netcheck.api` for a browser UI, with its OpenAPI (Swagger) description."""

from .app import make_server, serve
from .openapi import OPENAPI

__all__ = ["OPENAPI", "make_server", "serve"]
