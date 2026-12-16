# Two stages: the build compiles with the toolchain, the runtime is distroless
# with no shell, no package manager and a non-root user.

FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
# The Swagger page compiles the spec in (src/docs.rs).
COPY openapi.yaml ./
COPY src ./src
RUN cargo build --release --locked \
 && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/kodsync /usr/local/bin/kodsync
# The SQLite file lives in /data, owned by the non-root user.
COPY --from=build --chown=nonroot:nonroot /data /data
ENV KODSYNC_ADDR=0.0.0.0:8080 \
    KODSYNC_DATABASE=/data/kodsync.db
EXPOSE 8080
VOLUME ["/data"]
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/kodsync"]
