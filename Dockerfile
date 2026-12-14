# Build stage
FROM rust:1.90-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev libxml2-dev libxmlsec1-dev libltdl-dev libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN cargo build --release --features dashboard

# Runtime stage
FROM rust:1.90-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libxml2 libxmlsec1 libxmlsec1-openssl libltdl7 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/pqc-guard-dashboard /usr/local/bin/
EXPOSE 8080
CMD ["pqc-guard-dashboard", "--bind", "0.0.0.0:8080", "--db", "/data/pqc.db"]
