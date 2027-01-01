import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Check, Download, Eye, EyeOff, LogOut, Shield, X } from 'lucide-react';
import { BrandMark } from './BrandMark';
import {
  isFirebaseConfigured,
  signInWithGoogle,
  signOutFirebase,
} from '../lib/firebase';
import {
  loginAccount,
  registerAccount,
  setStoredToken,
  type AuthSession,
  type LiveHealth,
} from '../lib/saasApi';

interface AuthPortalProps {
  open: boolean;
  initialMode?: 'login' | 'register';
  session: AuthSession | null;
  health: LiveHealth | null;
  onClose: () => void;
  onAuthenticated: (session: AuthSession) => void;
}

const SPRING = { type: 'spring' as const, stiffness: 380, damping: 36, mass: 0.9 };

function scorePassword(value: string): { level: number; label: string } {
  if (!value) return { level: 0, label: '' };
  let score = 0;
  if (value.length >= 6) score += 1;
  if (value.length >= 10) score += 1;
  if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score += 1;
  if (/[0-9]/.test(value) || /[^A-Za-z0-9]/.test(value)) score += 1;
  const labels = ['', 'Weak', 'Fair', 'Good', 'Strong'];
  return { level: score, label: labels[score] ?? '' };
}

export function AuthPortal({
  open,
  initialMode = 'login',
  session,
  health,
  onClose,
  onAuthenticated,
}: AuthPortalProps) {
  const [mode, setMode] = useState<'login' | 'register'>(initialMode);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const usernameRef = useRef<HTMLInputElement>(null);

  // Sync tab mode every time the modal opens or caller changes initialMode
  useEffect(() => {
    if (!open) return;
    setMode(initialMode);
    setError('');
    setNotice('');
    const t = window.setTimeout(() => usernameRef.current?.focus(), 60);
    return () => window.clearTimeout(t);
  }, [open, initialMode]);

  // Dismiss cleanly with Escape
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const authEnabled = Boolean(health?.auth_enabled ?? session?.auth_enabled);
  const isRealAccount = Boolean(
    session?.authenticated &&
      session?.username &&
      session.username !== 'anonymous' &&
      session.username !== 'local-admin',
  );
  const isLocalAdmin = Boolean(session?.authenticated && session?.username === 'local-admin');

  const pwStrength = useMemo(() => scorePassword(password), [password]);

  const handleModeSwitch = (next: 'login' | 'register') => {
    setMode(next);
    setError('');
    setNotice('');
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');

    const cleanUser = username.trim();
    if (cleanUser.length < 3) {
      setError('Username must be at least 3 characters.');
      return;
    }
    if (password.length < 6) {
      setError('Password must be at least 6 characters.');
      return;
    }
    if (mode === 'register' && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setBusy(true);
    try {
      const res =
        mode === 'register'
          ? await registerAccount(cleanUser, password)
          : await loginAccount(cleanUser, password);

      onAuthenticated({
        auth_enabled: res.auth_enabled,
        authenticated: true,
        username: res.username,
        role: res.role,
        owner_id: res.owner_id,
      });
      setNotice(
        mode === 'register'
          ? `Account created for ${res.username} (${res.role}).`
          : `Signed in as ${res.username} (${res.role}).`,
      );
      setPassword('');
      setConfirmPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach authentication server.');
    } finally {
      setBusy(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError('');
    setNotice('');
    setGoogleBusy(true);
    try {
      const user = await signInWithGoogle();
      onAuthenticated({
        auth_enabled: true,
        authenticated: true,
        username: user.displayName,
        role: 'client',
        owner_id: user.uid,
      });
      setNotice(`Signed in with Google as ${user.email}.`);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Google Sign-In could not complete.',
      );
    } finally {
      setGoogleBusy(false);
    }
  };

  const handleSignOut = () => {
    setStoredToken(null);
    void signOutFirebase();
    onAuthenticated({
      auth_enabled: authEnabled,
      authenticated: false,
      username: '',
      role: 'viewer',
    });
    setNotice('Signed out.');
  };

  return (
    <AnimatePresence>
      {open ? (
        <motion.div
          className="ns-modal-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          onClick={onClose}
          role="dialog"
          aria-modal="true"
          aria-label="NIDS Sentinel account access"
        >
          <motion.div
            className="ns-modal-card"
            initial={{ opacity: 0, y: 18, scale: 0.975 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 10, scale: 0.98 }}
            transition={SPRING}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="ns-modal-head">
              <BrandMark size={24} subtitle="Operator Account" />
              <button
                type="button"
                className="ns-icon-btn"
                onClick={onClose}
                aria-label="Close sign-in dialog"
              >
                <X size={16} />
              </button>
            </div>

            {!health ? (
              <div className="ns-auth-banner">
                <Shield size={14} />
                <span>
                  Sign in with <strong>Google (Firebase Auth)</strong> anywhere. Local backend
                  credentials require port 8005.
                </span>
              </div>
            ) : !authEnabled ? (
              <div className="ns-auth-banner">
                <Shield size={14} />
                <span>
                  Local dev mode is active (<code>NIDS_AUTH_ENABLED=false</code>). Create an
                  account below to prepare multi-tenant keys, or enable auth in <code>.env</code>.
                </span>
              </div>
            ) : null}

            {isRealAccount ? (
              <div className="ns-auth-signed">
                <div className="ns-signed-summary">
                  <span className="ns-signed-check">
                    <Check size={14} />
                  </span>
                  <div>
                    <strong>{session?.username}</strong>
                    <span className="ns-mono-muted">
                      Role: {session?.role}
                      {session?.owner_id ? ` / ${session.owner_id}` : ''}
                    </span>
                  </div>
                </div>

                {notice ? <p className="ns-form-note">{notice}</p> : null}

                <div className="ns-auth-actions-stack">
                  <motion.a
                    whileTap={{ scale: 0.98 }}
                    href="#downloads"
                    onClick={onClose}
                    className="ns-btn ns-btn-primary ns-btn-full"
                  >
                    <Download size={15} />
                    Download sensor
                  </motion.a>
                  <button
                    type="button"
                    className="ns-btn ns-btn-ghost ns-btn-full"
                    onClick={handleSignOut}
                  >
                    <LogOut size={14} />
                    Sign out
                  </button>
                </div>
              </div>
            ) : (
              <>
                <motion.button
                  whileTap={{ scale: 0.98 }}
                  type="button"
                  className="ns-btn ns-btn-google ns-btn-full"
                  onClick={() => void handleGoogleSignIn()}
                  disabled={googleBusy || busy || !isFirebaseConfigured}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                    <path
                      fill="#4285F4"
                      d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
                    />
                    <path
                      fill="#34A853"
                      d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"
                    />
                    <path
                      fill="#EA4335"
                      d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
                    />
                  </svg>
                  {googleBusy ? 'Connecting Google...' : 'Continue with Google'}
                </motion.button>

                <div className="ns-auth-divider">
                  <span>or use local operator credentials</span>
                </div>

                <div className="ns-segmented ns-segmented-full" role="tablist" aria-label="Authentication mode">
                  {(['login', 'register'] as const).map((tab) => {
                    const active = mode === tab;
                    return (
                      <button
                        key={tab}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className={`ns-segmented-btn ${active ? 'is-active' : ''}`}
                        onClick={() => handleModeSwitch(tab)}
                      >
                        {active ? (
                          <motion.span
                            layoutId="auth-tab-pill"
                            className="ns-segmented-pill"
                            transition={SPRING}
                          />
                        ) : null}
                        <span className="ns-segmented-label">
                          {tab === 'login' ? 'Sign in' : 'Create account'}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {isLocalAdmin && mode === 'login' ? (
                  <p className="ns-auth-subhint">
                    Currently running as <code>local-admin</code> without a password gate.
                  </p>
                ) : null}

                <form onSubmit={handleSubmit} className="ns-auth-form" noValidate>
                  <label className="ns-field">
                    <span>Username</span>
                    <input
                      ref={usernameRef}
                      type="text"
                      autoComplete="username"
                      placeholder="your-name"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      required
                    />
                  </label>

                  <label className="ns-field">
                    <span>Password</span>
                    <div className="ns-input-wrap">
                      <input
                        type={showPassword ? 'text' : 'password'}
                        autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                        placeholder="At least 6 characters"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        required
                      />
                      <button
                        type="button"
                        className="ns-input-eye"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                      >
                        {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                      </button>
                    </div>
                    {mode === 'register' && password.length > 0 ? (
                      <div className="ns-pw-meter" aria-live="polite">
                        <div className="ns-pw-bars">
                          {[1, 2, 3, 4].map((step) => (
                            <i
                              key={step}
                              className={
                                pwStrength.level >= step
                                  ? pwStrength.level <= 1
                                    ? 'is-weak'
                                    : pwStrength.level <= 2
                                      ? 'is-fair'
                                      : 'is-strong'
                                  : ''
                              }
                            />
                          ))}
                        </div>
                        <span className="ns-mono">{pwStrength.label}</span>
                      </div>
                    ) : null}
                  </label>

                  {mode === 'register' ? (
                    <label className="ns-field">
                      <span>Confirm password</span>
                      <input
                        type={showPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        placeholder="Repeat password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        required
                      />
                    </label>
                  ) : null}

                  {error ? (
                    <p className="ns-form-error" role="alert">
                      {error}
                    </p>
                  ) : null}
                  {notice ? <p className="ns-form-note">{notice}</p> : null}

                  <motion.button
                    whileTap={{ scale: 0.98 }}
                    type="submit"
                    className="ns-btn ns-btn-primary ns-btn-full"
                    disabled={busy}
                  >
                    {busy
                      ? mode === 'login'
                        ? 'Signing in...'
                        : 'Creating account...'
                      : mode === 'login'
                        ? 'Sign in'
                        : 'Create account'}
                  </motion.button>
                </form>

                <p className="ns-auth-foot">
                  Salted PBKDF2-SHA256 hashing with signed HS256 bearer tokens issued directly by
                  your FastAPI backend.
                </p>
              </>
            )}
          </motion.div>
        </motion.div>
      ) : null}
    </AnimatePresence>
  );
}
