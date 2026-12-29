import { createAuthClient } from 'better-auth/react';

/**
 * Better Auth React client.
 * Uses same-origin `/api/auth/*` automatically:
 * - On Vercel: handled by Serverless Function `api/auth/[...all].ts`
 * - Locally: proxied by Vite to Express (`http://127.0.0.1:4174`)
 */
export const authClient = createAuthClient();

export interface AuthProviderStatus {
  ok: boolean;
  provider: 'better-auth';
  googleConfigured: boolean;
  callbackUrl: string;
}

export async function checkBetterAuthStatus(): Promise<AuthProviderStatus> {
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const callbackUrl = `${origin}/api/auth/callback/google`;

  try {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 3500);
    try {
      const res = await fetch('/api/auth/config', { signal: controller.signal });
      if (!res.ok) {
        return { ok: false, provider: 'better-auth', googleConfigured: false, callbackUrl };
      }
      const data = (await res.json()) as {
        ok?: boolean;
        googleConfigured?: boolean;
        callbackUrl?: string;
      };
      return {
        ok: Boolean(data.ok),
        provider: 'better-auth',
        googleConfigured: Boolean(data.googleConfigured),
        callbackUrl: data.callbackUrl || callbackUrl,
      };
    } finally {
      window.clearTimeout(timer);
    }
  } catch {
    return { ok: false, provider: 'better-auth', googleConfigured: false, callbackUrl };
  }
}

export async function signInWithGoogleBetterAuth(): Promise<void> {
  const status = await checkBetterAuthStatus();
  if (!status.ok) {
    throw new Error(
      'Better Auth endpoint is unreachable. Ensure the API server or Vercel function is running.',
    );
  }
  if (!status.googleConfigured) {
    throw new Error(
      `Google OAuth credentials are not set yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to your environment variables and set the Google authorized redirect URI to ${status.callbackUrl}.`,
    );
  }

  const res = await authClient.signIn.social({
    provider: 'google',
    callbackURL: '/',
  });

  if (res?.error) {
    const err = res.error as { message?: string; statusText?: string; status?: number };
    const detail = err.message || err.statusText || (err.status ? `HTTP ${err.status}` : '');
    throw new Error(
      detail
        ? `Google sign-in failed: ${detail}`
        : 'Unable to start Google sign-in with Better Auth.',
    );
  }
}

export async function signInWithEmailBetterAuth(
  email: string,
  password: string,
): Promise<void> {
  const res = await authClient.signIn.email({
    email: email.trim(),
    password,
    callbackURL: '/',
  });
  if (res?.error) {
    const err = res.error as { message?: string; statusText?: string; status?: number };
    throw new Error(
      err.message || err.statusText || (err.status ? `Login failed (HTTP ${err.status})` : 'Invalid email or password.'),
    );
  }
}

export async function signUpWithEmailBetterAuth(
  name: string,
  email: string,
  password: string,
): Promise<void> {
  const cleanEmail = email.trim();
  const displayName = name.trim() || cleanEmail.split('@')[0] || 'Founder';
  const res = await authClient.signUp.email({
    name: displayName,
    email: cleanEmail,
    password,
    callbackURL: '/',
  });
  if (res?.error) {
    const err = res.error as { message?: string; statusText?: string; status?: number };
    throw new Error(
      err.message || err.statusText || (err.status ? `Sign up failed (HTTP ${err.status})` : 'Unable to create account.'),
    );
  }
}

export async function signOutBetterAuth(): Promise<void> {
  try {
    await authClient.signOut();
  } catch {
    // Ignore transient network errors during sign out
  }
}

export function getDisplayUser(user: {
  id: string;
  name?: string | null;
  email?: string | null;
  image?: string | null;
}) {
  const email = user.email ?? '';
  const name = user.name?.trim() || (email ? email.split('@')[0] : 'Signed-in User');
  const initials = (name[0] || email[0] || 'U').toUpperCase();
  return {
    id: user.id,
    name,
    email,
    avatarUrl: user.image ?? null,
    initials,
  };
}
