# syntax=docker/dockerfile:1
# Builds notario-server plus notario client binaries for Linux and Windows (offered at /downloads).
FROM rust:1.99-bookworm AS build
# cmake and nasm: aws-lc-sys (the rustls crypto provider) may need them, mostly for Windows.
RUN apt-get update && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 cmake nasm \
 && rm -rf /var/lib/apt/lists/* && rustup target add x86_64-pc-windows-gnu
WORKDIR /src
ENV CARGO_TARGET_DIR=/src/target
COPY . .
RUN cargo build --release --locked -p notario-server -p notario \
 && cargo build --release --locked -p notario --target x86_64-pc-windows-gnu

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /var/lib/notario notario \
 && mkdir -p /var/lib/notario /usr/share/notario/downloads && chown notario /var/lib/notario
COPY --from=build /src/target/release/notario-server /src/target/release/notario /usr/local/bin/
COPY --from=build /src/target/release/notario /usr/share/notario/downloads/notario-linux-x86_64
COPY --from=build /src/target/x86_64-pc-windows-gnu/release/notario.exe /usr/share/notario/downloads/notario-windows-x86_64.exe
ENV NOTARIO_DATA_DIR=/var/lib/notario NOTARIO_DOWNLOADS_DIR=/usr/share/notario/downloads
USER notario
VOLUME /var/lib/notario
EXPOSE 80 443
ENTRYPOINT ["notario-server"]
CMD ["serve"]
