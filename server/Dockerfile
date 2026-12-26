# Two stages: the build compiles with the toolchain, the runtime is distroless
# with no shell, no package manager and a non-root user.

FROM rust:1.100-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
# The Swagger page compiles the spec in (src/docs.rs).
COPY openapi.yaml ./
COPY src ./src
RUN cargo build --release --locked \
 && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /src/target/release/kodsync /usr/local/bin/kodsync
# The SQLite file lives in /data, owned by the non-root user.
COPY --from=build --chown=nonroot:nonroot /data /data
ENV KODSYNC_ADDR=0.0.0.0:8080 \
    KODSYNC_DATABASE=/data/kodsync.db
EXPOSE 8080
VOLUME ["/data"]
USER nonroot:nonroot
# The binary asks its own /healthz: the image has no shell and no curl.
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/kodsync", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/kodsync"]
