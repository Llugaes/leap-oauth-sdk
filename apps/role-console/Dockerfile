FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
WORKDIR /opt/sdk
COPY pyproject.toml LICENSE README.md ./
COPY src ./src
COPY testdata/feishu_native_v2_vectors.json testdata/
WORKDIR /opt/sdk/apps/role-console
COPY apps/role-console/pyproject.toml apps/role-console/uv.lock ./
RUN uv sync --locked --no-dev --no-editable --no-install-project

FROM python:3.12-slim
WORKDIR /opt/sdk/apps/role-console
COPY --from=build /opt/sdk/apps/role-console/.venv .venv
COPY apps/role-console/role_console ./role_console
ENV PATH="/opt/sdk/apps/role-console/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "uvicorn", "role_console.app:production", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
