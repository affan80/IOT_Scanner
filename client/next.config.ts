import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  reactCompiler: true,
  // Export as static HTML to avoid SSR issues
  output: 'export',
};

export default nextConfig;
