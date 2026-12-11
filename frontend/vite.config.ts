import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The build lands in ../web so every existing way of serving the app keeps
// working unchanged: Flask (/web/), `python -m http.server` and GitHub Pages.
// base "./" keeps asset URLs relative to /web/.
export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../web",
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
  },
  server: {
    // `npm run dev` proxies the API and seed data to a local Flask/http.server.
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/data": "http://127.0.0.1:8000",
    },
  },
});
