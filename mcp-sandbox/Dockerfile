FROM python:3.12.12-slim AS build
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir \
    fastapi==0.167.0 mcp==2.3.0 pydantic==2.14.4 uvicorn==0.56.0

FROM python:3.12.12-slim
WORKDIR /app
ENV PATH="/opt/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home --uid 10002 sandbox
COPY --from=build /opt/venv /opt/venv
COPY server.py ./
USER sandbox
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=4s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/openapi.json', timeout=3)"]
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
