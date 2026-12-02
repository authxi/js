import { defaultServerConditions } from 'vite';
import { defineConfig } from 'vitest/config';

// Workspace packages resolve to their TypeScript sources, not dist/.
export default defineConfig({
    ssr: { resolve: { conditions: ['@authxi/source', ...defaultServerConditions] } },
});
