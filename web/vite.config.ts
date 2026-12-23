import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// 빌드 결과는 백엔드가 같은 출처에서 제공한다(prism/api.py의 spa)
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../prism/static/app', emptyOutDir: true, assetsInlineLimit: 0 },
})
