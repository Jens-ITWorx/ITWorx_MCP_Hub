# syntax=docker/dockerfile:1.7
FROM python:3.13.16-alpine3.24@sha256:2d9aefe2fef018a7eb2c13064c89c71929800fd2e5dccdbf52ea5da5bb8d929a

COPY infrastructure/images/install-base-security-updates.sh /tmp/install-base-security-updates.sh
RUN sh /tmp/install-base-security-updates.sh \
    && rm /tmp/install-base-security-updates.sh

ARG GIT_REVISION
ARG GIT_SOURCE_TREE
ARG IMAGE_VERSION
ARG SOURCE_DATE_EPOCH
ARG BUILD_DATE

COPY infrastructure/images/remove-runtime-installers.sh /tmp/remove-runtime-installers.sh
RUN sh /tmp/remove-runtime-installers.sh \
    && rm /tmp/remove-runtime-installers.sh

RUN addgroup -g 10002 broker \
    && adduser -D -u 10002 -G broker -s /sbin/nologin broker

COPY services/docker_read_broker /opt/broker/docker_read_broker
COPY packages/__init__.py /opt/broker/packages/__init__.py
COPY packages/hub_runtime /opt/broker/packages/hub_runtime
RUN chown -R 10002:10002 /opt/broker

LABEL org.opencontainers.image.title="itworx-mcp-hub-docker-read-broker" \
      org.opencontainers.image.revision="${GIT_REVISION}" \
      org.opencontainers.image.source="https://gitea.example.com/jens/itworx-mcp-hub" \
      org.opencontainers.image.source-tree="${GIT_SOURCE_TREE}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.source-date-epoch="${SOURCE_DATE_EPOCH}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="ITWorx"

WORKDIR /opt/broker
USER 10002:10002
EXPOSE 8080
ENTRYPOINT ["python", "-m", "docker_read_broker.server"]
