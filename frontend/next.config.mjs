// Static export: `npm run export` writes plain HTML/JS/CSS into ../app/static/dashboard,
// which FastAPI serves at /dashboard. Same origin as the API, so no CORS and no second server.
/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "export",
  basePath: "/dashboard",
  trailingSlash: true,
  images: { unoptimized: true },
};
export default nextConfig;
