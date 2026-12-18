"""Errors shared by the server modules."""

from __future__ import annotations


class ServiceError(Exception):
    """A request problem, carrying the HTTP status it should become."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
