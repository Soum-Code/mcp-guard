FROM python:3.13-slim AS base
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1
COPY pyproject.toml ./
# Install the dependencies before the source, so a code change does not download them again.
RUN mkdir -p src/mcp_guard && touch src/mcp_guard/__init__.py && pip install --no-cache-dir -e .
COPY src ./src
COPY config ./config

FROM base AS test
RUN pip install --no-cache-dir -e ".[test]"
COPY tests ./tests
COPY scripts/bench.py ./scripts/bench.py
CMD ["pytest"]

FROM base AS runtime
USER nobody
EXPOSE 8080
CMD ["uvicorn", "--factory", "mcp_guard.proxy:create_app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
