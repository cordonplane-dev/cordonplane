# Single Render web service. Only the gateway listens on a public interface.
FROM python:3.12.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.14 /uv /usr/local/bin/uv
WORKDIR /app/gateway
COPY gateway/pyproject.toml gateway/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project --no-editable

FROM python:3.12.12-slim
WORKDIR /app/gateway
ENV PATH="/app/gateway/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 \
    APP_ENV=production ALLOW_PRIVATE_UPSTREAMS=true \
    MCP_UPSTREAM=http://127.0.0.1:8001 MCP_ALLOWLIST='["http://127.0.0.1:8001"]' \
    PII_SPACY_MODEL=en_core_web_sm REDIS_KEY_PREFIX=prod:
RUN useradd --create-home --uid 10001 gateway
COPY --from=build /app/gateway/.venv .venv
COPY gateway/app/ app/
COPY mcp-sandbox/server.py ./
USER gateway
EXPOSE 8000
CMD ["bash", "-ec", "env -i PATH=$PATH HOME=$HOME uvicorn server:app --host 127.0.0.1 --port 8001 & uvicorn app.main:app --host 0.0.0.0 --port 8000 & wait -n"]
