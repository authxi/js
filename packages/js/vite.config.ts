import { defineConfig } from 'vite';

// The <script> build: https://cdn.authxi.com/authxi.js exposes `window.Authxi`.
export default defineConfig({
    build: {
        outDir: 'dist/cdn',
        emptyOutDir: true,
        minify: true,
        sourcemap: true,
        lib: { entry: 'src/global.ts', name: 'Authxi', formats: ['iife'], fileName: () => 'authxi.js' },
    },
});
