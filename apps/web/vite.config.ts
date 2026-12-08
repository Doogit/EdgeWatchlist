import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Static build only: no server code, no Netlify Functions (D-52).
export default defineConfig({
  plugins: [react()],
  // Only VITE_-prefixed variables reach the bundle; none may hold a key (the build scan checks).
  envPrefix: "VITE_",
  build: {
    outDir: "dist",
    sourcemap: false,
    // Inline assets would need data: in the CSP.
    assetsInlineLimit: 0,
  },
});
