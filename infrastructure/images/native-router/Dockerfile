# Packaging only. The context contains the two approved Linux/amd64 executables.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --chmod=0555 hub-plane hub-health /usr/local/bin/
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["/usr/local/bin/hub-health", "router"]
ENTRYPOINT ["/usr/local/bin/hub-plane", "--governed"]
