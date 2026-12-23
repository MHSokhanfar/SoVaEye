import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  LogIn,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useAuth } from '../../context/OperatorAuthContext';
import type { BootstrapValidationResponseDto } from '../admin/adminTypes';
import { Button, Input } from '../ui';

type WizardStep = 1 | 2 | 3 | 4 | 5;

const WIZARD_STEPS: ReadonlyArray<{ step: WizardStep; label: string; shortLabel: string }> = [
  { step: 1, label: 'Welcome', shortLabel: 'Welcome' },
  { step: 2, label: 'Super Admin Account', shortLabel: 'Account' },
  { step: 3, label: 'Security Validation', shortLabel: 'Validate' },
  { step: 4, label: 'Review & Create', shortLabel: 'Review' },
  { step: 5, label: 'Setup Complete', shortLabel: 'Complete' },
];

const RESERVED_NAMES_CLIENT = new Set([
  'root',
  'system',
  'daemon',
  'nobody',
  'anonymous',
  'guest',
  'null',
  'undefined',
  'none',
  'api',
  'auth',
  'bootstrap',
  'setup',
  'login',
  'logout',
  'me',
  'self',
  'sovaeye',
  'service',
  'localhost',
]);

function evaluateClientPasswordStrength(
  password: string,
  username: string,
  email: string,
  minLength: number,
  maxLength: number
) {
  const lower = password.toLowerCase();
  const normalizedUser = username.trim().toLowerCase();
  const emailLocal = email.trim().toLowerCase().split('@')[0] ?? '';

  const checks = [
    {
      id: 'length',
      label: `${minLength}–${maxLength} characters`,
      passed: password.length >= minLength && password.length <= maxLength,
    },
    { id: 'uppercase', label: 'Uppercase letter (A–Z)', passed: /[A-Z]/.test(password) },
    { id: 'lowercase', label: 'Lowercase letter (a–z)', passed: /[a-z]/.test(password) },
    { id: 'number', label: 'Numeric digit (0–9)', passed: /[0-9]/.test(password) },
    {
      id: 'symbol',
      label: 'Special symbol (!@#$%...)',
      passed: /[^A-Za-z0-9\s]/.test(password),
    },
    {
      id: 'identity',
      label: 'Does not contain username or email',
      passed:
        password.length > 0 &&
        (!normalizedUser || normalizedUser.length < 3 || !lower.includes(normalizedUser)) &&
        (!emailLocal || emailLocal.length < 3 || !lower.includes(emailLocal)),
    },
  ];

  const passedCount = checks.filter((c) => c.passed).length;
  const allPassed = password.length > 0 && passedCount === checks.length && !/^\s|\s$/.test(password);

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (!password) {
    score = 0;
  } else if (passedCount <= 2) {
    score = 1;
  } else if (!allPassed) {
    score = 2;
  } else if (password.length >= 16) {
    score = 4;
  } else {
    score = 3;
  }

  const label = score <= 1 ? 'Weak' : score === 2 ? 'Fair' : score === 3 ? 'Good' : 'Strong';
  return { checks, score, label, allPassed };
}

export function FirstRunSetupWizard() {
  const {
    pendingSetupUser,
    bootstrapTokenRequired,
    bootstrapTokenConfigured,
    productionMode,
    usernamePolicy,
    passwordPolicy,
    submitting,
    clearAuthError,
    validateBootstrapCandidate,
    bootstrapSuperAdmin,
    completeSetupOnboarding,
    signOutFromSetupCompletion,
    refreshAuthStatus,
  } = useAuth();

  const [step, setStep] = useState<WizardStep>(pendingSetupUser ? 5 : 1);

  // Administrator-chosen account fields (username is NEVER pre-filled or hardcoded)
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [bootstrapToken, setBootstrapToken] = useState('');

  // Password visibility toggles
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [showToken, setShowToken] = useState(false);

  // Step 2 inline validation feedback
  const [accountError, setAccountError] = useState<string | null>(null);

  // Step 3 server-side validation state
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] =
    useState<BootstrapValidationResponseDto | null>(null);
  const [validationTransportError, setValidationTransportError] = useState<string | null>(null);
  const [alreadyInitializedDetected, setAlreadyInitializedDetected] = useState(false);

  // Step 4 confirmation & submission state
  const [confirmedReview, setConfirmedReview] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [createInFlight, setCreateInFlight] = useState(false);

  useEffect(() => {
    if (pendingSetupUser && step !== 5) {
      setStep(5);
    }
  }, [pendingSetupUser, step]);

  const strength = useMemo(
    () =>
      evaluateClientPasswordStrength(
        password,
        username,
        email,
        passwordPolicy.minLength,
        passwordPolicy.maxLength
      ),
    [password, username, email, passwordPolicy.minLength, passwordPolicy.maxLength]
  );

  const passwordsMatch = password.length > 0 && confirmPassword.length > 0 && password === confirmPassword;
  const passwordMismatch = confirmPassword.length > 0 && password !== confirmPassword;

  const trimmedUsername = username.trim();
  const usernameFormatValid =
    /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$/.test(trimmedUsername) &&
    !trimmedUsername.includes('..') &&
    !/[.-]$/.test(trimmedUsername) &&
    !RESERVED_NAMES_CLIENT.has(trimmedUsername.toLowerCase());

  const runServerValidation = useCallback(async () => {
    setValidating(true);
    setValidationTransportError(null);
    setValidationResult(null);
    setAlreadyInitializedDetected(false);

    const res = await validateBootstrapCandidate({
      username: username.trim(),
      displayName: displayName.trim() || undefined,
      email: email.trim() || undefined,
      password,
      confirmPassword,
      bootstrapToken: bootstrapToken.trim() || undefined,
    });

    setValidating(false);
    if (!res.ok) {
      if (res.code === 'IAM_ALREADY_BOOTSTRAPPED') {
        setAlreadyInitializedDetected(true);
      }
      setValidationTransportError(res.error ?? 'Security validation failed.');
      return;
    }
    setValidationResult(res.data ?? null);
  }, [validateBootstrapCandidate, username, displayName, email, password, confirmPassword, bootstrapToken]);

  const handleContinueToValidation = async (e: FormEvent) => {
    e.preventDefault();
    setAccountError(null);
    clearAuthError();

    if (!trimmedUsername) {
      setAccountError('Please choose an administrator username.');
      return;
    }
    if (!password) {
      setAccountError('Please enter a strong password.');
      return;
    }
    if (!confirmPassword) {
      setAccountError('Please confirm your password.');
      return;
    }
    if (password !== confirmPassword) {
      setAccountError('Password and confirmation password do not match.');
      return;
    }
    if (bootstrapTokenRequired && !bootstrapToken.trim()) {
      setAccountError('Server setup authorization token is required for this environment.');
      return;
    }

    setConfirmedReview(false);
    setSubmitError(null);
    setStep(3);
    await runServerValidation();
  };

  const handleProvisionAccount = async (e: FormEvent) => {
    e.preventDefault();
    if (createInFlight || submitting || !confirmedReview) return;

    setCreateInFlight(true);
    setSubmitError(null);
    setAlreadyInitializedDetected(false);
    clearAuthError();

    try {
      const res = await bootstrapSuperAdmin(
        {
          username: validationResult?.normalizedUsername ?? username.trim(),
          displayName:
            validationResult?.normalizedDisplayName ?? (displayName.trim() || undefined),
          email: validationResult?.normalizedEmail ?? (email.trim() || undefined),
          password,
          confirmPassword,
          bootstrapToken: bootstrapToken.trim() || undefined,
        },
        { deferSessionActivation: true }
      );

      if (!res.ok) {
        if (res.code === 'IAM_ALREADY_BOOTSTRAPPED') {
          setAlreadyInitializedDetected(true);
        }
        setSubmitError(res.error ?? 'Unable to create the initial Super Admin account.');
        return;
      }

      // Immediately purge sensitive fields from component state memory upon success.
      setPassword('');
      setConfirmPassword('');
      setBootstrapToken('');
      setShowPassword(false);
      setShowConfirmPassword(false);
      setShowToken(false);
      setStep(5);
    } finally {
      setCreateInFlight(false);
    }
  };

  const strengthBarColor =
    strength.score <= 1
      ? 'bg-red-500'
      : strength.score === 2
      ? 'bg-amber-500'
      : strength.score === 3
      ? 'bg-blue-500'
      : 'bg-emerald-500';

  const strengthTextColor =
    strength.score <= 1
      ? 'text-red-600 dark:text-red-400'
      : strength.score === 2
      ? 'text-amber-600 dark:text-amber-400'
      : strength.score === 3
      ? 'text-blue-600 dark:text-blue-400'
      : 'text-emerald-600 dark:text-emerald-400';

  return (
    <div className="space-y-6" data-testid="first-run-setup-wizard">
      {/* 5-Step Progress Bar */}
      <nav aria-label="Initial setup progress" className="w-full">
        <ol className="grid grid-cols-5 gap-1.5 sm:gap-2">
          {WIZARD_STEPS.map((item) => {
            const isCompleted = step > item.step || (step === 5 && item.step === 5);
            const isCurrent = step === item.step;
            return (
              <li
                key={item.step}
                aria-current={isCurrent ? 'step' : undefined}
                className="flex flex-col items-center text-center"
              >
                <div
                  className={`flex h-7 w-7 items-center justify-center rounded-full border text-xs font-semibold tabular-nums transition-colors ${
                    isCompleted
                      ? 'border-emerald-600 bg-emerald-600 text-white dark:border-emerald-500 dark:bg-emerald-500'
                      : isCurrent
                      ? 'border-blue-600 bg-blue-600 text-white dark:border-blue-500 dark:bg-blue-500'
                      : 'border-slate-300 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
                  }`}
                >
                  {isCompleted && item.step < 5 ? (
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    item.step
                  )}
                </div>
                <span
                  className={`mt-1.5 text-[11px] font-medium leading-tight ${
                    isCurrent
                      ? 'text-slate-900 dark:text-slate-100'
                      : isCompleted
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <span className="hidden sm:inline">{item.label}</span>
                  <span className="sm:hidden">{item.shortLabel}</span>
                </span>
              </li>
            );
          })}
        </ol>
      </nav>

      {/* Step 1 — Welcome */}
      {step === 1 && (
        <div className="space-y-5" data-testid="setup-step-welcome">
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
              Step 1 of 5 · Initial Installation
            </p>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50">
              Welcome to SoVaEye Enterprise
            </h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              SoVaEye provides defensive web, API, and infrastructure security assessments,
              evidence-backed compliance posture tracking, and governed remediation management.
            </p>
          </div>

          <div className="space-y-3 text-xs text-slate-600 dark:text-slate-300">
            <div className="font-semibold text-slate-900 dark:text-slate-100">
              What this initial setup will configure
            </div>
            <ul className="space-y-2.5">
              <li className="flex items-start gap-2.5">
                <span className="mt-0.5 font-mono text-[11px] font-semibold text-blue-600 dark:text-blue-400">
                  01
                </span>
                <span>
                  <strong className="font-medium text-slate-900 dark:text-slate-100">
                    Administrator-selected credentials:
                  </strong>{' '}
                  Choose your own Super Admin username and strong password. No default or hardcoded
                  credentials exist.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="mt-0.5 font-mono text-[11px] font-semibold text-blue-600 dark:text-blue-400">
                  02
                </span>
                <span>
                  <strong className="font-medium text-slate-900 dark:text-slate-100">
                    Server-enforced Super Admin role:
                  </strong>{' '}
                  The initial account automatically receives the protected Super Admin system role
                  with full identity, configuration, and governance authority.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="mt-0.5 font-mono text-[11px] font-semibold text-blue-600 dark:text-blue-400">
                  03
                </span>
                <span>
                  <strong className="font-medium text-slate-900 dark:text-slate-100">
                    Permanent setup lock:
                  </strong>{' '}
                  Once provisioning succeeds, this first-run setup flow is permanently closed in the
                  application database and cannot be replayed.
                </span>
              </li>
            </ul>
          </div>

          {productionMode && !bootstrapTokenConfigured && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-950 dark:border-amber-800/60 dark:bg-amber-950/35 dark:text-amber-200"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <div className="font-semibold">Production Setup Authorization Required</div>
                <p className="mt-0.5 leading-relaxed">
                  Production web setup requires{' '}
                  <code className="font-mono">SOVAEYE_BOOTSTRAP_TOKEN</code> (at least 16
                  characters) configured in the server environment, or local CLI provisioning via{' '}
                  <code className="font-mono">scripts/bootstrap-super-admin.ts</code>.
                </p>
              </div>
            </div>
          )}

          <div className="flex justify-end pt-2">
            <Button
              type="button"
              variant="primary"
              onClick={() => {
                clearAuthError();
                setStep(2);
              }}
              data-testid="setup-begin-btn"
            >
              <span>Begin Initial Setup</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>
      )}

      {/* Step 2 — Super Admin Account */}
      {step === 2 && (
        <form
          onSubmit={handleContinueToValidation}
          className="space-y-4"
          data-testid="setup-step-account"
          noValidate
        >
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
              Step 2 of 5 · Administrator Identity
            </p>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50">
              Configure Super Admin Account
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Choose the username and strong password for the primary system administrator.
            </p>
          </div>

          {/* Read-only server-assigned role notice (no role selector exposed) */}
          <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
              <ShieldCheck className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
              <span>Assigned System Role</span>
            </div>
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Super Admin · Server-Enforced
            </span>
          </div>

          <Input
            id="setup-username"
            label="Super Admin Username"
            value={username}
            onChange={(e) => {
              setUsername(e.target.value);
              setAccountError(null);
            }}
            required
            autoComplete="username"
            placeholder="e.g. secops.lead"
            hint={usernamePolicy.patternDescription}
            error={
              trimmedUsername.length > 0 && !usernameFormatValid
                ? RESERVED_NAMES_CLIENT.has(trimmedUsername.toLowerCase())
                  ? 'That username is reserved by the system. Choose another username.'
                  : 'Use 3–64 characters starting with a letter or number (letters, numbers, ., _, -; no consecutive dots or trailing dot/hyphen).'
                : undefined
            }
            data-testid="setup-username-input"
          />

          <div className="grid gap-3.5 sm:grid-cols-2">
            <Input
              id="setup-display-name"
              label="Display Name (Optional)"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="e.g. Security Operations Lead"
              data-testid="setup-display-name-input"
            />
            <Input
              id="setup-email"
              label="Work Email (Optional)"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="e.g. secops@company.com"
              data-testid="setup-email-input"
            />
          </div>

          {/* Password with accessible visibility toggle */}
          <div className="space-y-1.5">
            <label
              htmlFor="setup-password"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="setup-password"
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setAccountError(null);
                }}
                required
                autoComplete="new-password"
                placeholder={`At least ${passwordPolicy.minLength} characters`}
                data-testid="setup-password-input"
                className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-3 pr-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100 dark:placeholder:text-slate-500"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                data-testid="toggle-password-visibility"
                className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-slate-500 hover:text-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-slate-400 dark:hover:text-slate-200"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {/* Real-time Password Strength Meter & Checklist */}
          <div className="space-y-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-700 dark:text-slate-300">
                Password Strength
              </span>
              <span
                className={`font-semibold ${
                  password ? strengthTextColor : 'text-slate-500 dark:text-slate-400'
                }`}
                data-testid="password-strength-label"
              >
                {password ? strength.label : 'Not entered'}
              </span>
            </div>
            <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
              {[1, 2, 3, 4].map((segment) => (
                <div
                  key={segment}
                  className={`h-1.5 rounded-full transition-colors ${
                    strength.score >= segment
                      ? strengthBarColor
                      : 'bg-slate-200 dark:bg-slate-800'
                  }`}
                />
              ))}
            </div>
            <ul className="grid gap-1 pt-0.5 text-[11px] sm:grid-cols-2">
              {strength.checks.map((chk) => (
                <li
                  key={chk.id}
                  className={`flex items-center gap-1.5 ${
                    chk.passed
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <CheckCircle2
                    className={`h-3.5 w-3.5 shrink-0 ${
                      chk.passed
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-400 dark:text-slate-600'
                    }`}
                  />
                  <span>{chk.label}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Confirm Password with accessible visibility toggle */}
          <div className="space-y-1.5">
            <label
              htmlFor="setup-confirm-password"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Confirm Password
            </label>
            <div className="relative">
              <input
                id="setup-confirm-password"
                type={showConfirmPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  setAccountError(null);
                }}
                required
                autoComplete="new-password"
                placeholder="Re-enter your password"
                data-testid="setup-confirm-password-input"
                className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-3 pr-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100 dark:placeholder:text-slate-500"
              />
              <button
                type="button"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                aria-label={
                  showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                }
                data-testid="toggle-confirm-password-visibility"
                className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-slate-500 hover:text-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-slate-400 dark:hover:text-slate-200"
              >
                {showConfirmPassword ? (
                  <EyeOff className="h-4 w-4" />
                ) : (
                  <Eye className="h-4 w-4" />
                )}
              </button>
            </div>
            {passwordMismatch && (
              <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                Passwords do not match.
              </p>
            )}
            {passwordsMatch && (
              <p className="text-xs text-emerald-700 dark:text-emerald-400">
                Passwords match.
              </p>
            )}
          </div>

          {(bootstrapTokenRequired || bootstrapTokenConfigured) && (
            <div className="space-y-1.5">
              <label
                htmlFor="setup-bootstrap-token"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Server Setup Authorization Token
              </label>
              <div className="relative">
                <input
                  id="setup-bootstrap-token"
                  type={showToken ? 'text' : 'password'}
                  value={bootstrapToken}
                  onChange={(e) => {
                    setBootstrapToken(e.target.value);
                    setAccountError(null);
                  }}
                  required={bootstrapTokenRequired}
                  placeholder="Enter SOVAEYE_BOOTSTRAP_TOKEN value"
                  data-testid="setup-bootstrap-token-input"
                  className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-3 pr-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-100 dark:placeholder:text-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowToken((prev) => !prev)}
                  aria-label={showToken ? 'Hide authorization token' : 'Show authorization token'}
                  className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {showToken ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
          )}

          {accountError && (
            <div
              role="alert"
              data-testid="setup-account-error"
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              {accountError}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setStep(1)}
              data-testid="setup-back-to-welcome"
            >
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Back</span>
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={submitting}
              data-testid="setup-validate-btn"
            >
              <span>Run Security Validation</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </form>
      )}

      {/* Step 3 — Security Validation */}
      {step === 3 && (
        <div className="space-y-4" data-testid="setup-step-validation">
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
              Step 3 of 5 · Server-Side Policy Verification
            </p>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50">
              Security Validation
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Verifying username normalization, reserved-name rules, password policy compliance, and
              server-enforced role assignment before provisioning.
            </p>
          </div>

          {validating ? (
            <div className="flex items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-300">
              <RefreshCw className="h-4 w-4 animate-spin text-blue-600 dark:text-blue-400" />
              <span>Validating account configuration against enterprise security policy…</span>
            </div>
          ) : validationTransportError ? (
            <div
              role="alert"
              data-testid="setup-validation-error"
              className="space-y-3 rounded-lg border border-red-200 bg-red-50 p-4 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              <div className="flex items-start gap-2.5">
                <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  <div className="font-semibold">Validation Could Not Complete</div>
                  <p className="mt-0.5 leading-relaxed">{validationTransportError}</p>
                </div>
              </div>
              {alreadyInitializedDetected ? (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void refreshAuthStatus()}
                >
                  <LogIn className="h-3.5 w-3.5" />
                  <span>Go to Sign In</span>
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void runServerValidation()}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>Retry Validation</span>
                </Button>
              )}
            </div>
          ) : validationResult ? (
            <div className="space-y-3">
              <div
                className={`flex items-start gap-2.5 rounded-lg border p-3.5 text-xs ${
                  validationResult.valid
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
                    : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-200'
                }`}
                role={validationResult.valid ? 'status' : 'alert'}
                data-testid="setup-validation-summary"
              >
                {validationResult.valid ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
                )}
                <div>
                  <div className="font-semibold">
                    {validationResult.valid
                      ? 'All Security Policy Checks Passed'
                      : 'Security Policy Validation Found Issues'}
                  </div>
                  <p className="mt-0.5 leading-relaxed opacity-90">
                    {validationResult.valid
                      ? 'Your chosen administrator username and password satisfy all enterprise security policies.'
                      : 'Review the items below and return to Step 2 to update your account details.'}
                  </p>
                </div>
              </div>

              <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-slate-50 text-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-[#0D1424]">
                <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div>
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      Username Format &amp; Reserved Name Policy
                    </div>
                    <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                      {validationResult.fieldErrors.username
                        ? validationResult.fieldErrors.username
                        : `Normalized username: ${validationResult.normalizedUsername}`}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 font-semibold ${
                      validationResult.fieldErrors.username
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {validationResult.fieldErrors.username ? 'Failed' : 'Passed'}
                  </span>
                </li>

                <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div>
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      Password Policy &amp; Strength ({validationResult.passwordStrength.label})
                    </div>
                    <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                      {validationResult.fieldErrors.password
                        ? validationResult.fieldErrors.password
                        : 'Meets length, complexity, and identity-exclusion requirements.'}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 font-semibold ${
                      validationResult.fieldErrors.password
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {validationResult.fieldErrors.password ? 'Failed' : 'Passed'}
                  </span>
                </li>

                <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div>
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      Password Confirmation
                    </div>
                    <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                      {validationResult.fieldErrors.confirmPassword
                        ? validationResult.fieldErrors.confirmPassword
                        : 'Password confirmation matches.'}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 font-semibold ${
                      validationResult.fieldErrors.confirmPassword
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-700 dark:text-emerald-400'
                    }`}
                  >
                    {validationResult.fieldErrors.confirmPassword ? 'Failed' : 'Passed'}
                  </span>
                </li>

                {validationResult.fieldErrors.email && (
                  <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                    <div>
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        Work Email Format
                      </div>
                      <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                        {validationResult.fieldErrors.email}
                      </div>
                    </div>
                    <span className="shrink-0 font-semibold text-red-600 dark:text-red-400">
                      Failed
                    </span>
                  </li>
                )}

                {validationResult.fieldErrors.bootstrapToken && (
                  <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                    <div>
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        Server Setup Authorization Token
                      </div>
                      <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                        {validationResult.fieldErrors.bootstrapToken}
                      </div>
                    </div>
                    <span className="shrink-0 font-semibold text-red-600 dark:text-red-400">
                      Failed
                    </span>
                  </li>
                )}

                <li className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div>
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      Server-Assigned Role
                    </div>
                    <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                      {validationResult.assignedRole.name} (enforced server-side; immutable during
                      initial setup)
                    </div>
                  </div>
                  <span className="shrink-0 font-semibold text-emerald-700 dark:text-emerald-400">
                    Verified
                  </span>
                </li>
              </ul>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setStep(2)}
              data-testid="setup-back-to-account"
            >
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Edit Account Details</span>
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={!validationResult?.valid || validating}
              onClick={() => {
                setSubmitError(null);
                setStep(4);
              }}
              data-testid="setup-continue-review-btn"
            >
              <span>Continue to Review</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>
      )}

      {/* Step 4 — Review & Create */}
      {step === 4 && (
        <form
          onSubmit={handleProvisionAccount}
          className="space-y-4"
          data-testid="setup-step-review"
        >
          <div className="border-b border-slate-200 pb-4 dark:border-slate-800">
            <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
              Step 4 of 5 · Final Confirmation
            </p>
            <h2 className="mt-1 text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50">
              Review &amp; Create Super Admin
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              Confirm the sanitized account summary below. Creating this account will permanently
              close first-run setup for this SoVaEye deployment.
            </p>
          </div>

          <dl className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-slate-50 text-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Administrator Username</dt>
              <dd
                className="font-mono font-semibold text-slate-900 dark:text-slate-100"
                data-testid="review-username"
              >
                {validationResult?.normalizedUsername ?? username.trim()}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Display Name</dt>
              <dd className="font-medium text-slate-900 dark:text-slate-100">
                {validationResult?.normalizedDisplayName ?? (displayName.trim() || username.trim())}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Work Email</dt>
              <dd className="font-medium text-slate-900 dark:text-slate-100">
                {validationResult?.normalizedEmail || 'Not specified'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Assigned System Role</dt>
              <dd
                className="font-semibold text-blue-700 dark:text-blue-400"
                data-testid="review-role"
              >
                Super Admin (Server-Enforced)
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Password</dt>
              <dd className="flex items-center gap-1.5 text-slate-700 dark:text-slate-300">
                <Lock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                <span>Validated · Protected with salted scrypt hashing</span>
              </dd>
            </div>
          </dl>

          <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-200 p-3.5 text-xs text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:text-slate-300 dark:hover:bg-slate-900/60">
            <input
              id="setup-confirm-checkbox"
              type="checkbox"
              checked={confirmedReview}
              onChange={(e) => setConfirmedReview(e.target.checked)}
              data-testid="setup-confirm-checkbox"
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-700 dark:bg-slate-900"
            />
            <span className="leading-relaxed">
              I confirm these account details and authorize creating the initial{' '}
              <strong className="font-semibold text-slate-900 dark:text-slate-100">
                Super Admin
              </strong>{' '}
              account and permanently closing first-run setup.
            </span>
          </label>

          {submitError && (
            <div
              role="alert"
              data-testid="setup-submit-error"
              className="space-y-2.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
            >
              <p>{submitError}</p>
              {alreadyInitializedDetected && (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => void refreshAuthStatus()}
                >
                  <LogIn className="h-3.5 w-3.5" />
                  <span>Go to Sign In</span>
                </Button>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <Button
              type="button"
              variant="secondary"
              disabled={createInFlight || submitting}
              onClick={() => setStep(3)}
              data-testid="setup-back-to-validation"
            >
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Back</span>
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={!confirmedReview || createInFlight || submitting}
              loading={createInFlight || submitting}
              data-testid="setup-create-account-btn"
            >
              <span>Create Super Admin Account</span>
            </Button>
          </div>
        </form>
      )}

      {/* Step 5 — Setup Complete */}
      {step === 5 && (
        <div className="space-y-5" data-testid="setup-step-complete">
          <div className="flex items-start gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-emerald-50 text-emerald-600 dark:bg-emerald-950/40 dark:text-emerald-400">
              <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                Step 5 of 5 · Initialization Complete
              </p>
              <h2 className="mt-0.5 text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-50">
                SoVaEye Initial Setup Complete
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Your initial Super Admin account has been provisioned and first-run setup is now
                permanently closed in the application database.
              </p>
            </div>
          </div>

          <dl className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-slate-50 text-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-[#0D1424]">
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Provisioned Username</dt>
              <dd
                className="font-mono font-semibold text-slate-900 dark:text-slate-100"
                data-testid="complete-username"
              >
                {pendingSetupUser?.username ?? validationResult?.normalizedUsername ?? 'Configured'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">Assigned Role</dt>
              <dd className="font-semibold text-slate-900 dark:text-slate-100">Super Admin</dd>
            </div>
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <dt className="text-slate-500 dark:text-slate-400">First-Run Setup Status</dt>
              <dd className="font-semibold text-emerald-700 dark:text-emerald-400">
                Permanently Closed
              </dd>
            </div>
          </dl>

          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            For your security, your password is never displayed or stored in browser storage. An
            authenticated HttpOnly session is ready if you choose to continue directly.
          </p>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <Button
              type="button"
              variant="secondary"
              onClick={() => void signOutFromSetupCompletion()}
              data-testid="setup-goto-login-btn"
            >
              <span>Sign Out &amp; Go to Login</span>
            </Button>
            <Button
              type="button"
              variant="primary"
              onClick={() => completeSetupOnboarding()}
              data-testid="setup-continue-app-btn"
            >
              <span>Continue to SoVaEye</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
