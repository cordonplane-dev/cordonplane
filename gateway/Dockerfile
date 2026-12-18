FROM python:3.12.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.14 /uv /usr/local/bin/uv
WORKDIR /app/gateway
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-editable \
    && .venv/bin/python -c "import en_core_web_sm"

FROM python:3.12.12-slim
WORKDIR /app/gateway
ENV PATH="/app/gateway/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home --uid 10001 gateway
COPY --from=build /app/gateway/.venv .venv
COPY app/ app/
USER gateway
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=4s --start-period=30s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
