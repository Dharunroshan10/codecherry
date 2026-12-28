import { createClient, type Session, type SupabaseClient, type User } from '@supabase/supabase-js';

const rawUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim() ?? '';
const rawPublishableKey =
  (
    (import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined) ||
    (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)
  )?.trim() ?? '';

const isPlaceholder =
  !rawUrl ||
  !rawPublishableKey ||
  rawUrl.includes('your-project-ref.supabase.co') ||
  rawPublishableKey.includes('your-supabase-publishable');

export const isSupabaseConfigured = !isPlaceholder;
export const supabaseProjectUrl = isSupabaseConfigured ? rawUrl.replace(/\/+$/, '') : '';

export const supabase: SupabaseClient | null = isSupabaseConfigured
  ? createClient(supabaseProjectUrl, rawPublishableKey, {
      auth: {
        flowType: 'pkce',
        autoRefreshToken: true,
        persistSession: true,
        detectSessionInUrl: true,
      },
    })
  : null;

export interface GoogleProviderStatus {
  reachable: boolean;
  googleEnabled: boolean;
  callbackUrl: string;
}

/**
 * Checks live Supabase Auth settings before redirecting so users are never stranded
 * on a raw JSON 400 page if the Google provider hasn't been toggled on yet.
 */
export async function checkGoogleProviderStatus(): Promise<GoogleProviderStatus> {
  const callbackUrl = supabaseProjectUrl
    ? `${supabaseProjectUrl}/auth/v1/callback`
    : 'https://<your-project-ref>.supabase.co/auth/v1/callback';

  if (!isSupabaseConfigured) {
    return { reachable: false, googleEnabled: false, callbackUrl };
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetch(`${supabaseProjectUrl}/auth/v1/settings`, {
      method: 'GET',
      headers: { apikey: rawPublishableKey },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { reachable: true, googleEnabled: true, callbackUrl };
    }
    const json = (await res.json()) as { external?: { google?: boolean } };
    return {
      reachable: true,
      googleEnabled: Boolean(json?.external?.google),
      callbackUrl,
    };
  } catch {
    // If settings probe fails due to network/CORS quirk, let signInWithOAuth proceed normally
    return { reachable: false, googleEnabled: true, callbackUrl };
  } finally {
    window.clearTimeout(timer);
  }
}

/**
 * Initiates Supabase Google OAuth using PKCE flow.
 */
export async function signInWithGoogleOAuth(): Promise<void> {
  if (!supabase) {
    throw new Error(
      'Supabase is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in your .env file.',
    );
  }

  const status = await checkGoogleProviderStatus();
  if (status.reachable && !status.googleEnabled) {
    throw new Error(
      `Google provider is currently disabled in your Supabase project. Enable Google in Supabase Dashboard → Authentication → Providers and set the callback URL to ${status.callbackUrl}.`,
    );
  }

  const redirectTo = `${window.location.origin}${window.location.pathname}`;
  const { data, error } = await supabase.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo,
      skipBrowserRedirect: true,
      queryParams: {
        access_type: 'offline',
        prompt: 'select_account',
      },
    },
  });

  if (error) {
    throw error;
  }

  if (data?.url) {
    window.location.assign(data.url);
  }
}

export async function getActiveSupabaseSession(): Promise<Session | null> {
  if (!supabase) return null;
  const { data } = await supabase.auth.getSession();
  return data.session ?? null;
}

export async function signOutSupabase(): Promise<void> {
  if (supabase) {
    await supabase.auth.signOut();
  }
}

/**
 * Display-only profile formatter.
 * NOTE: Never use user_metadata for authorization decisions; backend strictly verifies sub/JWT.
 */
export function getUserDisplayProfile(user: User): {
  id: string;
  email: string;
  name: string;
  avatarUrl: string | null;
  initials: string;
} {
  const meta = (user.user_metadata ?? {}) as Record<string, unknown>;
  const fullName =
    (typeof meta.full_name === 'string' && meta.full_name.trim()) ||
    (typeof meta.name === 'string' && meta.name.trim()) ||
    '';
  const email = user.email ?? '';
  const name = fullName || (email ? email.split('@')[0] : 'Signed-in User');
  const avatarUrl =
    (typeof meta.avatar_url === 'string' && meta.avatar_url.trim()) ||
    (typeof meta.picture === 'string' && meta.picture.trim()) ||
    null;
  const initials = (name[0] || email[0] || 'U').toUpperCase();

  return {
    id: user.id,
    email,
    name,
    avatarUrl,
    initials,
  };
}
