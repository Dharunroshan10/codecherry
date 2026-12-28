import { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { AlertCircle, Check, Copy } from 'lucide-react';
import { BrandMark } from './BrandMark';
import {
  isSupabaseConfigured,
  signInWithGoogleOAuth,
  supabaseProjectUrl,
} from '../lib/supabase';

interface LoginPageProps {
  onBack?: () => void;
  initialError?: string | null;
  authInitializing?: boolean;
}

function GoogleGlyph() {
  return (
    <svg
      width="17"
      height="17"
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="login-google-btn__glyph"
    >
      <path
        fill="#EA4335"
        d="M12 10.2v3.9h5.45c-.24 1.26-.97 2.33-2.06 3.05l3.33 2.58c1.94-1.79 3.06-4.43 3.06-7.56 0-.73-.07-1.43-.19-2.1H12z"
      />
      <path
        fill="#34A853"
        d="M12 22c2.76 0 5.08-.91 6.77-2.47l-3.33-2.58c-.92.62-2.1.99-3.44.99-2.64 0-4.88-1.78-5.68-4.18l-3.43 2.65C4.56 19.75 8.01 22 12 22z"
      />
      <path
        fill="#4A90E2"
        d="M6.32 13.76A5.99 5.99 0 0 1 6 12c0-.61.11-1.21.32-1.76L2.89 7.59A9.98 9.98 0 0 0 2 12c0 1.61.39 3.14 1.07 4.49l3.25-2.73z"
      />
      <path
        fill="#FBBC05"
        d="M12 6.06c1.5 0 2.84.52 3.9 1.53l2.92-2.92C17.07 3.02 14.76 2 12 2 8.01 2 4.56 4.25 2.89 7.59l3.43 2.65C7.12 7.84 9.36 6.06 12 6.06z"
      />
    </svg>
  );
}

function SpinnerArc() {
  return (
    <svg
      width="17"
      height="17"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="login-google-btn__spinner"
    >
      <circle
        cx="12"
        cy="12"
        r="8.5"
        stroke="rgba(255, 255, 255, 0.2)"
        strokeWidth="2.1"
      />
      <path
        d="M12 3.5a8.5 8.5 0 1 1-6.2 2.7"
        stroke="rgba(235, 243, 255, 0.92)"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * Animated 3D dot-matrix halftone wave & cobalt/cyan volumetric aurora
 * mirroring the lower-half atmospheric terrain of the reference UI.
 */
function LoginAuroraWaveCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let rafId = 0;
    let width = 0;
    let height = 0;
    let dpr = 1;
    let pointerX = 0;
    let pointerY = 0;
    let smoothX = 0;
    let smoothY = 0;

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onPointerMove = (e: PointerEvent) => {
      if (width <= 0 || height <= 0) return;
      pointerX = (e.clientX / width - 0.5) * 2;
      pointerY = (e.clientY / height - 0.5) * 2;
    };

    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    const startTime = performance.now();

    const drawFrame = (now: number) => {
      const t = reducedMotion ? 1.8 : (now - startTime) * 0.00055;
      smoothX += (pointerX - smoothX) * 0.04;
      smoothY += (pointerY - smoothY) * 0.04;

      ctx.clearRect(0, 0, width, height);

      // 1. Volumetric cobalt & cyan-teal aurora clouds anchored to bottom half
      const driftA = Math.sin(t * 0.9) * width * 0.05 + smoothX * 22;
      const driftB = Math.cos(t * 0.72) * width * 0.05 - smoothX * 18;

      const cobaltGlow = ctx.createRadialGradient(
        width * 0.36 + driftA,
        height * 0.92 + smoothY * 14,
        10,
        width * 0.36 + driftA,
        height * 0.92,
        Math.max(width, height) * 0.56,
      );
      cobaltGlow.addColorStop(0, 'rgba(30, 84, 188, 0.52)');
      cobaltGlow.addColorStop(0.46, 'rgba(18, 56, 132, 0.25)');
      cobaltGlow.addColorStop(1, 'rgba(2, 3, 6, 0)');
      ctx.fillStyle = cobaltGlow;
      ctx.fillRect(0, height * 0.22, width, height * 0.78);

      const tealGlow = ctx.createRadialGradient(
        width * 0.67 + driftB,
        height * 0.95 - smoothY * 12,
        10,
        width * 0.67 + driftB,
        height * 0.95,
        Math.max(width, height) * 0.52,
      );
      tealGlow.addColorStop(0, 'rgba(54, 168, 168, 0.5)');
      tealGlow.addColorStop(0.44, 'rgba(26, 108, 138, 0.26)');
      tealGlow.addColorStop(1, 'rgba(2, 3, 6, 0)');
      ctx.fillStyle = tealGlow;
      ctx.fillRect(0, height * 0.25, width, height * 0.75);

      // 2. 3D perspective undulating dot-matrix halftone terrain
      const cols = width < 640 ? 96 : 158;
      const rows = width < 640 ? 42 : 62;
      const horizonY = height * 0.52;
      const cameraDist = 2.55;

      for (let r = 0; r < rows; r++) {
        // v=0 far horizon, v=1 near bottom edge
        const v = r / (rows - 1);
        const z = (1 - v) * 2.35 + 0.35;
        const persp = cameraDist / (cameraDist + z * 0.78);
        const rowFade = Math.sin(Math.min(1, v * 1.25) * Math.PI * 0.5);

        for (let c = 0; c < cols; c++) {
          const u = (c / (cols - 1)) * 2 - 1; // -1 .. 1
          const worldX = u * 1.85;

          // Multi-octave organic wave height + ridge slope
          const w1 = Math.sin(worldX * 2.35 + t * 1.45 - z * 1.7);
          const w2 = Math.cos(worldX * 1.4 - z * 2.55 + t * 1.05);
          const w3 = Math.sin((worldX + z) * 3.2 - t * 0.85) * 0.45;
          const elevation = (w1 * 0.52 + w2 * 0.48 + w3 * 0.32) * (0.35 + v * 0.65);

          // Crest highlight factor (0..1)
          const crest = Math.max(0, Math.min(1, (elevation + 0.85) / 1.7));

          const screenX =
            width * 0.5 + (worldX * width * 0.68 + smoothX * 24) * persp;
          const baseDepthY = horizonY + Math.pow(v, 1.22) * (height * 0.54);
          const screenY = baseDepthY - elevation * 42 * persp + smoothY * 10 * v;

          if (screenX < -10 || screenX > width + 10 || screenY < height * 0.42 || screenY > height + 10) {
            continue;
          }

          // Edge vignette + vertical fade into pitch-black top
          const edgeFade = Math.max(0, 1 - Math.pow(Math.abs(u) * 0.94, 2.6));
          const crestBoost = Math.pow(crest, 1.85);
          const alpha = rowFade * edgeFade * (0.045 + crestBoost * 0.5);
          if (alpha < 0.02) continue;

          // Color shifts from cobalt blue on left to sea-cyan on right crests
          const mix = Math.max(0, Math.min(1, (u + 1) * 0.5 + crest * 0.18));
          const red = Math.round(115 + mix * 55);
          const green = Math.round(172 + mix * 64);
          const blue = Math.round(255 - mix * 18);

          const radius = (0.58 + crestBoost * 0.82) * (0.68 + v * 0.52);

          ctx.fillStyle = `rgba(${red}, ${green}, ${blue}, ${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(screenX, screenY, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    rafId = window.requestAnimationFrame(drawFrame);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', onPointerMove);
    };
  }, []);

  return <canvas ref={canvasRef} className="login-page__canvas" aria-hidden="true" />;
}

export function LoginPage({
  onBack,
  initialError = null,
  authInitializing = false,
}: LoginPageProps) {
  const [signingIn, setSigningIn] = useState(false);
  const [btnHovered, setBtnHovered] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialError);
  const [copiedCallback, setCopiedCallback] = useState(false);

  useEffect(() => {
    if (initialError) setErrorMsg(initialError);
  }, [initialError]);

  const callbackUrl = supabaseProjectUrl
    ? `${supabaseProjectUrl}/auth/v1/callback`
    : '';

  async function handleGoogleLogin() {
    if (signingIn || authInitializing) return;
    setErrorMsg(null);
    setSigningIn(true);

    try {
      await signInWithGoogleOAuth();
    } catch (err) {
      setSigningIn(false);
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Unable to start Google authentication. Please try again.',
      );
    }
  }

  function handleBackClick() {
    if (signingIn) {
      setSigningIn(false);
      setErrorMsg(null);
      return;
    }
    setErrorMsg(null);
    onBack?.();
  }

  async function handleCopyCallback() {
    if (!callbackUrl) return;
    try {
      await navigator.clipboard.writeText(callbackUrl);
      setCopiedCallback(true);
      window.setTimeout(() => setCopiedCallback(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  const isBusy = signingIn || authInitializing;

  return (
    <div className="login-page" role="main" aria-label="Sign in to CodeWhale">
      <LoginAuroraWaveCanvas />
      <div className="login-page__vignette" aria-hidden="true" />

      <motion.div
        className="login-page__content"
        initial={{ opacity: 0, y: 14, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.48, ease: [0.2, 0.9, 0.24, 1] }}
      >
        <motion.div
          className="login-page__logo-wrap"
          animate={{ y: [0, -4, 0] }}
          transition={{ duration: 4.8, repeat: Infinity, ease: 'easeInOut' }}
        >
          <BrandMark
            className="login-page__logo"
            accent={btnHovered || isBusy ? 'blue' : null}
          />
        </motion.div>

        <h1 className="login-page__title">Welcome to CodeWhale</h1>

        <motion.div
          className="login-card"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.42, delay: 0.08, ease: [0.2, 0.9, 0.24, 1] }}
        >
          <button
            type="button"
            className={`login-google-btn ${isBusy ? 'login-google-btn--busy' : ''}`}
            onClick={() => void handleGoogleLogin()}
            onMouseEnter={() => setBtnHovered(true)}
            onMouseLeave={() => setBtnHovered(false)}
            disabled={authInitializing}
            aria-busy={isBusy}
          >
            {isBusy ? <SpinnerArc /> : <GoogleGlyph />}
            <span>Continue with Google</span>
          </button>

          {(onBack || signingIn) && (
            <button
              type="button"
              className="login-back-btn"
              onClick={handleBackClick}
            >
              Back
            </button>
          )}

          <AnimatePresence>
            {errorMsg && (
              <motion.div
                className="login-alert"
                role="alert"
                initial={{ opacity: 0, y: -4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.2 }}
              >
                <div className="login-alert__row">
                  <AlertCircle size={15} className="login-alert__icon" aria-hidden="true" />
                  <p className="login-alert__text">{errorMsg}</p>
                </div>
                {callbackUrl && errorMsg.includes('/auth/v1/callback') && (
                  <button
                    type="button"
                    className="login-alert__copy"
                    onClick={() => void handleCopyCallback()}
                  >
                    {copiedCallback ? (
                      <>
                        <Check size={12} aria-hidden="true" />
                        <span>Copied callback URI</span>
                      </>
                    ) : (
                      <>
                        <Copy size={12} aria-hidden="true" />
                        <span>Copy Supabase OAuth callback URI</span>
                      </>
                    )}
                  </button>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          {!isSupabaseConfigured && !errorMsg && (
            <p className="login-card__hint">
              Configure <code>VITE_SUPABASE_URL</code> &amp;{' '}
              <code>VITE_SUPABASE_PUBLISHABLE_KEY</code> in <code>.env</code> to enable Google OAuth.
            </p>
          )}
        </motion.div>
      </motion.div>
    </div>
  );
}
