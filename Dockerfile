FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1

COPY pyproject.toml uv.lock* README.md ./
COPY src/ ./src/
RUN uv sync --no-dev --no-editable

EXPOSE 8080

CMD ["uv", "run", "--no-dev", "uvicorn", "toolgate.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
