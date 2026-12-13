import os

import pytest
from dotenv import dotenv_values
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from app.core.config import ENV_FILE


@pytest.fixture
def require_database():
    url = os.environ.get("DATABASE_URL")
    if url is None:
        url = dotenv_values(ENV_FILE).get("DATABASE_URL")
    try:
        host = (make_url(url or "").host or "").lower()
    except (ArgumentError, ValueError):
        host = ""
    if not host or any(
        marker in host
        for marker in (
            "placeholder",
            "your_",
            "your-",
            "example.",
            ".invalid",
            "<",
        )
    ):
        pytest.skip("Live PostgreSQL URL missing or placeholder")
