/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        canvas: '#0F1115',
        surface: '#1A1D24',
        border: '#2E3440',
        neon: '#00F0FF',
        ink: '#F4F4F6',
        muted: '#A1A1AA',
        status: {
          safe: '#10B981',
          warn: '#F59E0B',
          danger: '#EF4444',
          isolated: '#71717A',
        },
      },
      fontFamily: {
        display: ['"Space Grotesk"', 'Inter', 'system-ui', 'sans-serif'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
    },
  },
  plugins: [],
}
