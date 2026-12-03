import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // A static site: the browser calls the node's API itself, so there is no server to run.
  // The signer's WebAssembly is served from public/signer/, built by scripts/build-signer.sh.
  output: "export",
};

export default nextConfig;
