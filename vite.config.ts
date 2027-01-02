import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

const apiProxy = {
  '/api': {
    target: 'http://127.0.0.1:4174',
    changeOrigin: true,
    ws: false,
  },
};

export default defineConfig(({ mode }) => {
  const fileEnv = loadEnv(mode, process.cwd(), '');
  const get = (key: string) => (process.env[key] ?? fileEnv[key] ?? '').trim();

  // Safely bridge Vercel's Supabase integration env vars without exposing any secret/service_role keys.
  const supabaseUrl =
    get('VITE_SUPABASE_URL') ||
    get('NEXT_PUBLIC_SUPABASE_URL') ||
    get('SUPABASE_URL');
  const supabasePublishableKey =
    get('VITE_SUPABASE_PUBLISHABLE_KEY') ||
    get('NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY') ||
    get('SUPABASE_PUBLISHABLE_KEY') ||
    get('VITE_SUPABASE_ANON_KEY') ||
    get('NEXT_PUBLIC_SUPABASE_ANON_KEY') ||
    get('SUPABASE_ANON_KEY');

  const razorpayKeyId =
    get('VITE_RAZORPAY_KEY_ID') ||
    get('NEXT_PUBLIC_RAZORPAY_KEY_ID');

  const posthogKey =
    get('VITE_POSTHOG_KEY') ||
    get('NEXT_PUBLIC_POSTHOG_KEY') ||
    get('POSTHOG_KEY');

  const posthogHost =
    get('VITE_POSTHOG_HOST') ||
    get('NEXT_PUBLIC_POSTHOG_HOST') ||
    get('POSTHOG_HOST') ||
    'https://us.i.posthog.com';

  return {
    plugins: [react()],
    define: {
      'import.meta.env.VITE_SUPABASE_URL': JSON.stringify(supabaseUrl),
      'import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY': JSON.stringify(supabasePublishableKey),
      'import.meta.env.VITE_RAZORPAY_KEY_ID': JSON.stringify(razorpayKeyId),
      'import.meta.env.VITE_POSTHOG_KEY': JSON.stringify(posthogKey),
      'import.meta.env.VITE_POSTHOG_HOST': JSON.stringify(posthogHost),
    },
    server: {
      proxy: apiProxy,
    },
    preview: {
      proxy: apiProxy,
    },
  };
});
