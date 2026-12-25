# syntax=docker/dockerfile:1.7
FROM node:24.18.1-bookworm-slim@sha256:235600a8101ab264e117b1768e925532262668dc9b581ef1dd7d96ced463b8e7 AS web-build

WORKDIR /workspace
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/web/package.json apps/web/package.json
COPY packages/ui/package.json packages/ui/package.json
RUN npm install --global pnpm@10.33.0 \
    && pnpm install --frozen-lockfile --filter @itworx-mcp-hub/web...
COPY apps/web apps/web
RUN pnpm --filter @itworx-mcp-hub/web build

FROM rust:1.91-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 AS runtime-build
WORKDIR /build
COPY services/native-runtime/Cargo.toml services/native-runtime/Cargo.lock services/native-runtime/*.rs services/native-runtime/build.sh ./
RUN sh build.sh

FROM python:3.13.16-alpine3.24@sha256:2d9aefe2fef018a7eb2c13064c89c71929800fd2e5dccdbf52ea5da5bb8d929a AS python-service

COPY infrastructure/images/install-base-security-updates.sh /tmp/install-base-security-updates.sh
RUN sh /tmp/install-base-security-updates.sh \
    && rm /tmp/install-base-security-updates.sh

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH

RUN addgroup -g 10001 hub \
    && adduser -D -u 10001 -G hub -s /sbin/nologin hub

COPY pyproject.toml uv.lock /opt/hub/
RUN python -m pip install --no-cache-dir uv==0.10.0 \
    && cd /opt/hub \
    && UV_NO_CACHE=1 UV_PROJECT_ENVIRONMENT=/opt/venv uv sync --locked --no-dev --no-install-project --no-build

COPY infrastructure/images/remove-runtime-installers.sh /tmp/remove-runtime-installers.sh
RUN sh /tmp/remove-runtime-installers.sh \
    && rm /tmp/remove-runtime-installers.sh

COPY packages /opt/hub/packages
COPY services /opt/hub/services
COPY scripts /opt/hub/scripts
COPY connectors /opt/hub/connectors
COPY catalog /opt/hub/catalog
COPY contracts /opt/hub/contracts
COPY plugins/itworx-gitea /opt/hub/plugins/itworx-gitea
COPY infrastructure/database /opt/hub/infrastructure/database
COPY --from=web-build /workspace/apps/web/dist /opt/hub/web-dist
RUN chown -R 10001:10001 /opt/hub

# Declared last: a build argument is part of the cache key of every later RUN, so
# declaring these earlier would rebuild the shared layers per service and revision.
ARG SERVICE_NAME=itworx-mcp-hub-service
ARG GIT_REVISION
ARG GIT_SOURCE_TREE
ARG IMAGE_VERSION
ARG SOURCE_DATE_EPOCH
ARG BUILD_DATE

ENV HUB_SOURCE_REVISION=${GIT_REVISION} \
    SERVICE_NAME=${SERVICE_NAME}

LABEL org.opencontainers.image.title="itworx-mcp-hub-${SERVICE_NAME}" \
      org.opencontainers.image.revision="${GIT_REVISION}" \
      org.opencontainers.image.source="https://gitea.example.com/jens/itworx-mcp-hub" \
      org.opencontainers.image.source-tree="${GIT_SOURCE_TREE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.source-date-epoch="${SOURCE_DATE_EPOCH}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="ITWorx"

WORKDIR /opt/hub
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python", "-m", "services.runtime"]

# The regular dispatcher still validates secrets before the native exec.
FROM python-service AS native-service
COPY --from=runtime-build --chmod=0555 /build/target/release/hub-runtime /hub-runtime
ENV HUB_NATIVE_RUNTIME=1

# Default builds of other services never require the Rust stage.
FROM python-service AS standard-service
