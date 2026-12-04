import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// base relativa: o build em dist/ funciona servido de qualquer subpasta.
export default defineConfig({
  base: './',
  plugins: [react()],
});
