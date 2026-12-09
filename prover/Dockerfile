# The image of a Starknet L1 devnet prover and of its proving workers: the `spq-prover` binary
# and the entrypoint that turns a pod's environment into its command line
# (deploy/k8s/entrypoint.sh, ROLE=prover or ROLE=prover-worker). It is apart from the devnet image
# because the prover builds on the proving repo's nightly toolchain (prover/rust-toolchain.toml).
# Built from the repository root, which holds the stable crates the prover uses by path:
#
#   docker build -f prover/Dockerfile -t <registry>/spq-prover:<tag> .

#
# The image is for x86-64 machines with AVX2 (x86-64-v3): Intel from Haswell on, and every AMD
# machine of GCE. On a CPU without it the binary dies of an illegal instruction, and GCE's N1
# family may still place a pod on one (Sandy Bridge, Ivy Bridge), so keep the prover's pods
# off N1 or build with `--build-arg TARGET_CPU=x86-64`. The families measured here have it:
# E2, C2D and N2. stwo compiles its AVX2
# code for the field and the FFT only when the target has it, and without it expect a proof to
# take about 1.6 times as long (6.2 s against 3.9 s on an e2-standard-32, 4.9 s against 2.9 s
# on a c2d-highcpu-32). For one CPU family, build with its name: on an Intel N2 with AVX-512,
# expect `--build-arg TARGET_CPU=x86-64-v4` to be about 13% faster again, and that binary
# dies on a CPU without AVX-512, so pin the pod to the family then.

# rustup installs the toolchain that prover/rust-toolchain.toml pins. The base images are pinned
# by digest, after the tag the digest was taken from; to update one, take the tag's current
# digest (`docker buildx imagetools inspect <tag>`).
FROM --platform=linux/amd64 rust:slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS build
ARG TARGET_CPU=x86-64-v3
WORKDIR /src
COPY . .
WORKDIR /src/prover
# The flag is the target's alone, with the target named: build scripts and procedural macros run
# on the machine that builds the image, which may lack the instructions (an emulated one does).
RUN CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=${TARGET_CPU}" \
    cargo build --release --locked -p prover_node --target x86_64-unknown-linux-gnu

FROM --platform=linux/amd64 debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN useradd --uid 10001 --create-home spq && mkdir /data && chown 10001 /data
COPY --from=build /src/prover/target/x86_64-unknown-linux-gnu/release/spq-prover /usr/local/bin/spq-prover
# The mode is set here, so the image does not depend on the mode of the file in the checkout.
COPY --chmod=0755 deploy/k8s/entrypoint.sh /usr/local/bin/spq-entrypoint
USER 10001
ENTRYPOINT ["/usr/local/bin/spq-entrypoint"]
