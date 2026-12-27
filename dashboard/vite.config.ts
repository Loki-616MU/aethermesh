import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// `npm run dev` proxies the API to a local aethermeshd (127.0.0.1:8080 by default).
const target = process.env.AETHERMESH_API ?? 'http://127.0.0.1:8080';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: { '/api': { target } } },
  build: { outDir: 'dist', emptyOutDir: true },
});
