# Build from site/: docker build -t riegel-site .
FROM rust:1.99.0-bookworm AS build
ENV CARGO_BUILD_JOBS=3
RUN cargo install topcoat-cli --version 0.12.1 --locked
WORKDIR /source
COPY . .
RUN cargo build --locked --release -p riegel-site \
    && topcoat asset bundle --release --package riegel-site

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 site
WORKDIR /app
# The binary loads its hashed asset bundle from ./assets next to itself.
COPY --from=build /source/target/release/riegel-site /app/server
COPY --from=build /source/target/release/assets /app/assets
USER site
ENV HOST=0.0.0.0
ENV PORT=8082
EXPOSE 8082
CMD ["./server"]
