# Stage 1: Build Rust WASM core + native zero-knowledge relay
FROM rust:1.94.1-slim-bookworm AS rust-builder
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown && cargo install --locked wasm-bindgen-cli --version 0.2.130
COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY crates/ crates/
RUN cargo build -p cocoon-wasm --target wasm32-unknown-unknown --release --locked \
 && wasm-bindgen --target web --out-dir /wasm-out target/wasm32-unknown-unknown/release/cocoon_wasm.wasm \
 && cargo build -p cocoon-relay --release --locked

# Stage 2: Build thin static frontend bundle
FROM node:22-slim AS web-builder
WORKDIR /src/app
COPY app/package.json app/package-lock.json ./
RUN npm ci
COPY app/ ./
COPY --from=rust-builder /wasm-out ./src/wasm
RUN npm run build

# Stage 3: Minimal runtime image (~25 MiB)
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=rust-builder /src/target/release/cocoon-relay /app/cocoon-relay
COPY --from=web-builder /src/app/dist /app/client
ENV HOST=0.0.0.0 PORT=8787 STATIC_DIR=/app/client
EXPOSE 8787
USER nobody
ENTRYPOINT ["/app/cocoon-relay"]
