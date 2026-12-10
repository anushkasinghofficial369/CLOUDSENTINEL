import type { NextConfig } from "next";

const backendOrigin =
  process.env.BACKEND_INTERNAL_URL ||
  process.env.CLOUDSENTINEL_API_PROXY_TARGET ||
  "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  allowedDevOrigins: ["*.e2b.app", "localhost", "127.0.0.1"],
  async rewrites() {
    return [
      {
        source: "/api/v1/:path*",
        destination: `${backendOrigin}/api/v1/:path*`,
      },
    ];
  },
};

export default nextConfig;
