# The image of a StarknetPQ devnet prover, or of a node that syncs with its proofs: the
# `spq-prover` binary and the entrypoint that turns a pod's environment into its command line
# (deploy/k8s/entrypoint.sh, ROLE=prover or ROLE=sync). It is apart from the devnet image
# because the prover builds on the proving repo's nightly toolchain (prover/rust-toolchain.toml).
# Built from the repository root, which holds the stable crates the prover uses by path:
#
#   docker build -f prover/Dockerfile -t <registry>/spq-prover:<tag> .

# rustup installs the toolchain that prover/rust-toolchain.toml pins.
FROM rust:slim-bookworm AS build
WORKDIR /src
COPY . .
WORKDIR /src/prover
RUN cargo build --release --locked -p prover_node

FROM debian:bookworm-slim
RUN useradd --uid 10001 --create-home spq && mkdir /data && chown 10001 /data
COPY --from=build /src/prover/target/release/spq-prover /usr/local/bin/spq-prover
# The mode is set here, so the image does not depend on the mode of the file in the checkout.
COPY --chmod=0755 deploy/k8s/entrypoint.sh /usr/local/bin/spq-entrypoint
USER 10001
ENTRYPOINT ["/usr/local/bin/spq-entrypoint"]
