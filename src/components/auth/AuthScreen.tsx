import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import { Button, Input, SoVaEyeLogo } from '../ui';
import { FirstRunSetupWizard } from './FirstRunSetupWizard';

type AuthScreenMode = 'login' | 'reset';

export function AuthScreen() {
  const {
    user,
    authenticated,
    requiresBootstrap,
    requiresFirstRunSetup,
    pendingSetupUser,
    passwordPolicy,
    submitting,
    authError,
    clearAuthError,
    login,
    completePasswordReset,
    changePassword,
    signOut,
  } = useAuth();

  const [mode, setMode] = useState<AuthScreenMode>('login');
  const [localError, setLocalError] = useState<string | null>(null);

  // Login state
  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [showLoginPassword, setShowLoginPassword] = useState(false);

  // One-time password reset state
  const [resetUsername, setResetUsername] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [resetNewPassword, setResetNewPassword] = useState('');
  const [resetConfirmPassword, setResetConfirmPassword] = useState('');

  // Forced password change state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');

  const forcedPasswordChange = Boolean(authenticated && user?.mustChangePassword);
  const showFirstRunWizard =
    !forcedPasswordChange && (requiresFirstRunSetup || requiresBootstrap || Boolean(pendingSetupUser));
  const displayedError = localError || authError;

  const passwordRules = [
    `At least ${passwordPolicy.minLength} characters (max ${passwordPolicy.maxLength})`,
    passwordPolicy.requireUppercase ? 'Uppercase letter (A–Z)' : null,
    passwordPolicy.requireLowercase ? 'Lowercase letter (a–z)' : null,
    passwordPolicy.requireNumber ? 'Numeric digit (0–9)' : null,
    passwordPolicy.requireSymbol ? 'Special symbol (!@#$%...)' : null,
  ].filter(Boolean) as string[];

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    clearAuthError();
    const res = await login(loginUsername.trim(), loginPassword);
    if (res.ok) {
      setLoginPassword('');
      setShowLoginPassword(false);
    }
  };

  const handleResetSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    clearAuthError();
    if (resetNewPassword !== resetConfirmPassword) {
      setLocalError('New password and confirmation do not match.');
      return;
    }
    const res = await completePasswordReset({
      username: resetUsername.trim(),
      resetToken: resetToken.trim(),
      newPassword: resetNewPassword,
    });
    if (res.ok) {
      setResetToken('');
      setResetNewPassword('');
      setResetConfirmPassword('');
    }
  };

  const handleForcedPasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    clearAuthError();
    if (newPassword !== confirmNewPassword) {
      setLocalError('New password and confirmation do not match.');
      return;
    }
    const res = await changePassword(currentPassword, newPassword);
    if (res.ok) {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
    }
  };

  return (
    <div
      className="flex min-h-screen flex-col items-center justify-center bg-slate-50 px-4 py-8 text-slate-900 dark:bg-[#0B1120] dark:text-slate-100 sm:py-10"
      data-testid="auth-screen"
    >
      <div className={`w-full space-y-6 ${showFirstRunWizard ? 'max-w-2xl' : 'max-w-lg'}`}>
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center">
          <SoVaEyeLogo variant="lockup" size="lg" />
          <p className="mt-2.5 text-xs text-slate-600 dark:text-slate-400">
            {showFirstRunWizard
              ? 'First-Run Installation & Initial Super Admin Onboarding'
              : 'Enterprise Defensive Security Assessment & Governance Platform'}
          </p>
        </div>

        {/* Main Card */}
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-[#111827] sm:p-7">
          {forcedPasswordChange && user ? (
            <form
              onSubmit={handleForcedPasswordSubmit}
              className="space-y-4"
              data-testid="forced-password-change-form"
            >
              <div className="flex items-start gap-3 rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-950 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <div className="font-semibold">Password Rotation Required</div>
                  <p className="mt-0.5 leading-relaxed opacity-90">
                    Signed in as <span className="font-mono font-semibold">{user.username}</span>.
                    You must set a new password before accessing SoVaEye workspaces or APIs.
                  </p>
                </div>
              </div>

              <Input
                id="forced-current-password"
                label="Current Password"
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
                autoComplete="current-password"
                data-testid="forced-current-password"
              />

              <Input
                id="forced-new-password"
                label="New Strong Password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                autoComplete="new-password"
                data-testid="forced-new-password"
              />

              <Input
                id="forced-confirm-password"
                label="Confirm New Password"
                type="password"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                required
                autoComplete="new-password"
                data-testid="forced-confirm-password"
              />

              <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <div className="font-semibold text-slate-800 dark:text-slate-200">
                  Password Policy
                </div>
                <ul className="mt-1 space-y-0.5">
                  {passwordRules.map((rule) => (
                    <li key={rule} className="flex items-center gap-1.5">
                      <CheckCircle2 className="h-3 w-3 text-blue-600 dark:text-blue-400" />
                      <span>{rule}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {displayedError && (
                <div
                  role="alert"
                  data-testid="auth-error-banner"
                  className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                >
                  {displayedError}
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-2">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  icon={<LogOut className="h-3.5 w-3.5" />}
                  onClick={() => void signOut()}
                >
                  Sign Out
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  loading={submitting}
                  data-testid="forced-password-submit"
                >
                  Update Password &amp; Continue
                </Button>
              </div>
            </form>
          ) : showFirstRunWizard ? (
            <FirstRunSetupWizard />
          ) : mode === 'login' ? (
            <form
              onSubmit={handleLoginSubmit}
              className="space-y-4"
              data-testid="login-form"
            >
              <div className="flex items-start gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                  <Lock className="h-4 w-4" />
                </span>
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                    Sign In to SoVaEye
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                    Authenticate with your enterprise username or email address.
                  </p>
                </div>
              </div>

              <Input
                id="login-username"
                label="Username or Email"
                value={loginUsername}
                onChange={(e) => setLoginUsername(e.target.value)}
                required
                autoComplete="username"
                placeholder="Enter your username or email"
                data-testid="login-username"
              />

              <div className="space-y-1.5">
                <label
                  htmlFor="login-password"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Password
                </label>
                <div className="relative">
                  <input
                    id="login-password"
                    type={showLoginPassword ? 'text' : 'password'}
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    required
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    data-testid="login-password"
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 pr-10 text-sm text-slate-900 placeholder-slate-400 transition-colors focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100 dark:placeholder-slate-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowLoginPassword((prev) => !prev)}
                    aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                    data-testid="login-toggle-password"
                    className="absolute inset-y-0 right-0 flex items-center px-2.5 text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    {showLoginPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>

              {displayedError && (
                <div
                  role="alert"
                  data-testid="auth-error-banner"
                  className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                >
                  {displayedError}
                </div>
              )}

              <Button
                type="submit"
                variant="primary"
                className="w-full justify-center"
                loading={submitting}
                data-testid="login-submit-btn"
              >
                Sign In
              </Button>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
                <span className="text-slate-500 dark:text-slate-400">
                  Have an administrator reset token?
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setLocalError(null);
                    clearAuthError();
                    setMode('reset');
                  }}
                  data-testid="switch-to-reset-btn"
                  className="font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  Complete Password Reset
                </button>
              </div>
            </form>
          ) : (
            <form
              onSubmit={handleResetSubmit}
              className="space-y-4"
              data-testid="password-reset-form"
            >
              <div className="flex items-start gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-amber-50 text-amber-700 dark:bg-amber-950/40 dark:text-amber-400">
                  <KeyRound className="h-4 w-4" />
                </span>
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                    Complete One-Time Password Reset
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                    Enter the single-use reset token issued by your SoVaEye administrator to set a
                    new strong password.
                  </p>
                </div>
              </div>

              <Input
                id="reset-username"
                label="Username or Email"
                value={resetUsername}
                onChange={(e) => setResetUsername(e.target.value)}
                required
                autoComplete="username"
                data-testid="reset-username"
              />

              <Input
                id="reset-token"
                label="One-Time Reset Token"
                type="password"
                value={resetToken}
                onChange={(e) => setResetToken(e.target.value)}
                required
                placeholder="Paste single-use reset token"
                data-testid="reset-token"
              />

              <div className="grid gap-3.5 sm:grid-cols-2">
                <Input
                  id="reset-new-password"
                  label="New Strong Password"
                  type="password"
                  value={resetNewPassword}
                  onChange={(e) => setResetNewPassword(e.target.value)}
                  required
                  autoComplete="new-password"
                  data-testid="reset-new-password"
                />
                <Input
                  id="reset-confirm-password"
                  label="Confirm Password"
                  type="password"
                  value={resetConfirmPassword}
                  onChange={(e) => setResetConfirmPassword(e.target.value)}
                  required
                  autoComplete="new-password"
                  data-testid="reset-confirm-password"
                />
              </div>

              {displayedError && (
                <div
                  role="alert"
                  data-testid="auth-error-banner"
                  className="rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                >
                  {displayedError}
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-1">
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setLocalError(null);
                    clearAuthError();
                    setMode('login');
                  }}
                >
                  Back to Sign In
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={submitting}
                  data-testid="reset-submit-btn"
                >
                  Reset Password &amp; Sign In
                </Button>
              </div>
            </form>
          )}
        </div>

        <div className="space-y-1.5 text-center text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
          <p>
            Sessions are protected with HttpOnly cookies, salted scrypt-v1 password hashing, and
            in-memory CSRF tokens. No credentials or session tokens are stored in browser web storage.
          </p>
          <p className="text-slate-400 dark:text-slate-500">
            SoVaEye · Created and developed by Mohammad Hossein Sokhanfar · Enterprise Pilot-Ready (Single-Node)
          </p>
        </div>
      </div>
    </div>
  );
}
