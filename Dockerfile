# The image of one Starknet L1 devnet process: the `spq-devnet` binary and the entrypoint that
# turns a pod's environment into its command line (deploy/k8s/entrypoint.sh).
#
#   docker build --build-arg SPQ_NODE_COMMIT=$(git rev-parse --short HEAD) \
#       -t <registry>/spq-devnet:<tag> .

# rustup installs the toolchain that rust-toolchain.toml pins. The base images are pinned by
# digest, after the tag the digest was taken from; to update one, take the tag's current digest
# (`docker buildx imagetools inspect <tag>`).
FROM rust:slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
WORKDIR /src
COPY . .
# The commit the binary says it was built from (the API's `spq_getNetwork`); empty for none.
# Every RUN after an ARG has it in its environment, and runs again when its value changes.
ARG SPQ_NODE_COMMIT=""
RUN cargo build --release --locked -p starknet-pq-devnet

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN useradd --uid 10001 --create-home spq && mkdir /data && chown 10001 /data
COPY --from=build /src/target/release/spq-devnet /usr/local/bin/spq-devnet
# The mode is set here, so the image does not depend on the mode of the file in the checkout.
COPY --chmod=0755 deploy/k8s/entrypoint.sh /usr/local/bin/spq-entrypoint
USER 10001
ENTRYPOINT ["/usr/local/bin/spq-entrypoint"]
