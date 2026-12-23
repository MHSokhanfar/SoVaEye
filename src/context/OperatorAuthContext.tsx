import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import type {
  BootstrapValidationResponseDto,
  IamAuthenticatedUserDto,
  IamAuthStatusDto,
  IamPasswordPolicyDto,
  IamUsernamePolicyDto,
} from '../components/admin/adminTypes';

const DEFAULT_USERNAME_POLICY: IamUsernamePolicyDto = {
  minLength: 3,
  maxLength: 64,
  patternDescription:
    '3 to 64 characters, starting with a letter or number, using letters, numbers, dots, underscores, or hyphens.',
};

const DEFAULT_PASSWORD_POLICY: IamPasswordPolicyDto = {
  minLength: 12,
  maxLength: 128,
  requireUppercase: true,
  requireLowercase: true,
  requireNumber: true,
  requireSymbol: true,
};

export interface BootstrapInput {
  username: string;
  displayName?: string;
  email?: string;
  password: string;
  confirmPassword?: string;
  bootstrapToken?: string;
}

export interface BootstrapResult {
  ok: boolean;
  error?: string;
  code?: string;
  user?: IamAuthenticatedUserDto;
}

export interface CompleteResetInput {
  username: string;
  resetToken: string;
  newPassword: string;
}

export interface ProfileUpdateInput {
  displayName?: string;
  email?: string | null;
}

export interface AuthContextValue {
  /** Active authenticated IAM user (backed by HttpOnly session cookie) */
  user: IamAuthenticatedUserDto | null;
  authenticated: boolean;
  bootstrapped: boolean;
  requiresBootstrap: boolean;
  setupCompleted: boolean;
  setupStatus: 'pending' | 'in_progress' | 'completed';
  requiresFirstRunSetup: boolean;
  pendingSetupUser: IamAuthenticatedUserDto | null;
  bootstrapTokenRequired: boolean;
  bootstrapTokenConfigured: boolean;
  productionMode: boolean;
  usernamePolicy: IamUsernamePolicyDto;
  passwordPolicy: IamPasswordPolicyDto;
  sessionTtlMinutes: number;
  /** Anti-CSRF token held strictly in React memory — NEVER persisted to web storage */
  csrfToken: string | null;
  /** Compatibility marker for existing views checking truthiness of active session */
  authToken: string | null;
  /** Compatibility identifier (authenticated username) */
  operatorId: string | null;
  /** Request headers to attach to API calls (includes X-CSRF-Token when authenticated) */
  authHeaders: Record<string, string> | null;
  /** Raw status payload from GET /api/auth/status */
  authStatus: IamAuthStatusDto | null;
  loadingStatus: boolean;
  submitting: boolean;
  authError: string | null;
  profileModalOpen: boolean;
  openProfileModal: () => void;
  closeProfileModal: () => void;
  /** Legacy modal hooks routed to Profile / Session modal */
  authModalOpen: boolean;
  openAuthModal: () => void;
  closeAuthModal: () => void;
  hasPermission: (permission: string) => boolean;
  hasAnyPermission: (permissions: readonly string[]) => boolean;
  refreshAuthStatus: () => Promise<void>;
  validateBootstrapCandidate: (
    input: BootstrapInput
  ) => Promise<{ ok: boolean; data?: BootstrapValidationResponseDto; error?: string; code?: string }>;
  bootstrapSuperAdmin: (
    input: BootstrapInput,
    options?: { deferSessionActivation?: boolean }
  ) => Promise<BootstrapResult>;
  completeSetupOnboarding: () => void;
  signOutFromSetupCompletion: () => Promise<void>;
  login: (username: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  /** Legacy wrapper calling enterprise login */
  authenticate: (username: string, password: string) => Promise<boolean>;
  completePasswordReset: (
    input: CompleteResetInput
  ) => Promise<{ ok: boolean; error?: string }>;
  changePassword: (
    currentPassword: string,
    newPassword: string
  ) => Promise<{ ok: boolean; error?: string }>;
  updateProfile: (input: ProfileUpdateInput) => Promise<{ ok: boolean; error?: string }>;
  signOut: () => Promise<void>;
  invalidateSession: () => void;
  clearAuthError: () => void;
}

const OperatorAuthContext = createContext<AuthContextValue | null>(null);

export function OperatorAuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<IamAuthenticatedUserDto | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [pendingSetupCompletion, setPendingSetupCompletion] = useState<{
    user: IamAuthenticatedUserDto;
    csrfToken: string | null;
  } | null>(null);
  const [authStatus, setAuthStatus] = useState<IamAuthStatusDto | null>(null);
  const [loadingStatus, setLoadingStatus] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [profileModalOpen, setProfileModalOpen] = useState<boolean>(false);
  const statusRequestSeqRef = useRef<number>(0);

  const refreshAuthStatus = useCallback(async () => {
    const requestSeq = ++statusRequestSeqRef.current;
    setLoadingStatus(true);
    try {
      const resp = await fetch('/api/auth/status', {
        credentials: 'include',
      });
      if (requestSeq !== statusRequestSeqRef.current) return;
      if (resp.ok) {
        const data = (await resp.json()) as IamAuthStatusDto;
        if (requestSeq !== statusRequestSeqRef.current) return;
        setAuthStatus(data);
        if (data.authenticated && data.user) {
          setUser(data.user);
          setCsrfToken(data.csrfToken ?? null);
        } else {
          setUser(null);
          setCsrfToken(null);
        }
      }
    } catch {
      // Non-fatal; AuthScreen or individual views display connectivity state
    } finally {
      if (requestSeq === statusRequestSeqRef.current) {
        setLoadingStatus(false);
      }
    }
  }, []);

  useEffect(() => {
    void refreshAuthStatus();
  }, [refreshAuthStatus]);

  const applyAuthenticatedPayload = useCallback(
    (payload: { user: IamAuthenticatedUserDto; csrfToken?: string | null }) => {
      statusRequestSeqRef.current += 1;
      setPendingSetupCompletion(null);
      setUser(payload.user);
      setCsrfToken(payload.csrfToken ?? null);
      setAuthStatus((prev) => ({
        authenticated: true,
        bootstrapped: true,
        requiresBootstrap: false,
        setupCompleted: true,
        setupStatus: 'completed',
        requiresFirstRunSetup: false,
        bootstrapTokenRequired: prev?.bootstrapTokenRequired ?? false,
        bootstrapTokenConfigured: prev?.bootstrapTokenConfigured ?? false,
        productionMode: prev?.productionMode ?? false,
        usernamePolicy: prev?.usernamePolicy ?? DEFAULT_USERNAME_POLICY,
        passwordPolicy: prev?.passwordPolicy ?? DEFAULT_PASSWORD_POLICY,
        sessionTtlMinutes: prev?.sessionTtlMinutes ?? 480,
        user: payload.user,
        csrfToken: payload.csrfToken ?? null,
      }));
    },
    []
  );

  const validateBootstrapCandidate = useCallback(
    async (
      input: BootstrapInput
    ): Promise<{
      ok: boolean;
      data?: BootstrapValidationResponseDto;
      error?: string;
      code?: string;
    }> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        if (input.bootstrapToken?.trim()) {
          headers['X-Bootstrap-Token'] = input.bootstrapToken.trim();
        }
        const resp = await fetch('/api/auth/bootstrap/validate', {
          method: 'POST',
          credentials: 'include',
          headers,
          body: JSON.stringify({
            username: input.username,
            displayName: input.displayName?.trim() || undefined,
            email: input.email?.trim() ? input.email.trim() : null,
            password: input.password,
            confirmPassword: input.confirmPassword,
            bootstrapToken: input.bootstrapToken?.trim() || undefined,
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          const msg =
            data?.error || `Validation request failed (HTTP ${resp.status}).`;
          return {
            ok: false,
            error: msg,
            code: typeof data?.code === 'string' ? data.code : undefined,
          };
        }
        return { ok: true, data: data as BootstrapValidationResponseDto };
      } catch {
        return {
          ok: false,
          error: 'Unable to reach server for security validation. Please retry.',
        };
      } finally {
        setSubmitting(false);
      }
    },
    []
  );

  const bootstrapSuperAdmin = useCallback(
    async (
      input: BootstrapInput,
      options?: { deferSessionActivation?: boolean }
    ): Promise<BootstrapResult> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        if (input.bootstrapToken?.trim()) {
          headers['X-Bootstrap-Token'] = input.bootstrapToken.trim();
        }
        const resp = await fetch('/api/auth/bootstrap', {
          method: 'POST',
          credentials: 'include',
          headers,
          body: JSON.stringify({
            username: input.username,
            displayName: input.displayName?.trim() || undefined,
            email: input.email?.trim() ? input.email.trim() : null,
            password: input.password,
            confirmPassword: input.confirmPassword,
            bootstrapToken: input.bootstrapToken?.trim() || undefined,
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.user) {
          const msg =
            data?.error || `Initial setup failed (HTTP ${resp.status}).`;
          setAuthError(msg);
          return {
            ok: false,
            error: msg,
            code: typeof data?.code === 'string' ? data.code : undefined,
          };
        }
        const createdUser = data.user as IamAuthenticatedUserDto;
        const issuedCsrf = typeof data.csrfToken === 'string' ? data.csrfToken : null;

        if (options?.deferSessionActivation) {
          statusRequestSeqRef.current += 1;
          setPendingSetupCompletion({ user: createdUser, csrfToken: issuedCsrf });
          setAuthStatus((prev) => ({
            authenticated: false,
            bootstrapped: true,
            requiresBootstrap: false,
            setupCompleted: true,
            setupStatus: 'completed',
            requiresFirstRunSetup: false,
            bootstrapTokenRequired: prev?.bootstrapTokenRequired ?? false,
            bootstrapTokenConfigured: prev?.bootstrapTokenConfigured ?? false,
            productionMode: prev?.productionMode ?? false,
            usernamePolicy: prev?.usernamePolicy ?? DEFAULT_USERNAME_POLICY,
            passwordPolicy: prev?.passwordPolicy ?? DEFAULT_PASSWORD_POLICY,
            sessionTtlMinutes: prev?.sessionTtlMinutes ?? 480,
            user: null,
            csrfToken: null,
          }));
        } else {
          applyAuthenticatedPayload({
            user: createdUser,
            csrfToken: issuedCsrf,
          });
        }
        return { ok: true, user: createdUser };
      } catch {
        const msg = 'Unable to reach initial setup endpoint. Please check server connectivity and retry.';
        setAuthError(msg);
        return { ok: false, error: msg };
      } finally {
        setSubmitting(false);
      }
    },
    [applyAuthenticatedPayload]
  );

  const completeSetupOnboarding = useCallback(() => {
    if (!pendingSetupCompletion) return;
    applyAuthenticatedPayload(pendingSetupCompletion);
  }, [pendingSetupCompletion, applyAuthenticatedPayload]);

  const signOutFromSetupCompletion = useCallback(async () => {
    const activeCsrf = pendingSetupCompletion?.csrfToken ?? csrfToken;
    setPendingSetupCompletion(null);
    try {
      const headers: Record<string, string> = {};
      if (activeCsrf) {
        headers['X-CSRF-Token'] = activeCsrf;
      }
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers,
      });
    } catch {
      // Clear state cleanly regardless of network errors
    }
    setUser(null);
    setCsrfToken(null);
    setAuthError(null);
    await refreshAuthStatus();
  }, [pendingSetupCompletion, csrfToken, refreshAuthStatus]);

  const login = useCallback(
    async (username: string, password: string): Promise<{ ok: boolean; error?: string }> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const resp = await fetch('/api/auth/login', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.user) {
          const msg = data?.error || `Authentication failed (HTTP ${resp.status}).`;
          setAuthError(msg);
          return { ok: false, error: msg };
        }
        applyAuthenticatedPayload({
          user: data.user as IamAuthenticatedUserDto,
          csrfToken: typeof data.csrfToken === 'string' ? data.csrfToken : null,
        });
        return { ok: true };
      } catch {
        const msg = 'Unable to reach authentication endpoint.';
        setAuthError(msg);
        return { ok: false, error: msg };
      } finally {
        setSubmitting(false);
      }
    },
    [applyAuthenticatedPayload]
  );

  const authenticate = useCallback(
    async (username: string, password: string): Promise<boolean> => {
      const res = await login(username, password);
      return res.ok;
    },
    [login]
  );

  const completePasswordReset = useCallback(
    async (input: CompleteResetInput): Promise<{ ok: boolean; error?: string }> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const resp = await fetch('/api/auth/password-reset/complete', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(input),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.user) {
          const msg = data?.error || `Password reset failed (HTTP ${resp.status}).`;
          setAuthError(msg);
          return { ok: false, error: msg };
        }
        applyAuthenticatedPayload({
          user: data.user as IamAuthenticatedUserDto,
          csrfToken: typeof data.csrfToken === 'string' ? data.csrfToken : null,
        });
        return { ok: true };
      } catch {
        const msg = 'Unable to reach password reset endpoint.';
        setAuthError(msg);
        return { ok: false, error: msg };
      } finally {
        setSubmitting(false);
      }
    },
    [applyAuthenticatedPayload]
  );

  const changePassword = useCallback(
    async (
      currentPassword: string,
      newPassword: string
    ): Promise<{ ok: boolean; error?: string }> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        if (csrfToken) {
          headers['X-CSRF-Token'] = csrfToken;
        }
        const resp = await fetch('/api/auth/change-password', {
          method: 'POST',
          credentials: 'include',
          headers,
          body: JSON.stringify({ currentPassword, newPassword }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.user) {
          const msg = data?.error || `Password update failed (HTTP ${resp.status}).`;
          setAuthError(msg);
          return { ok: false, error: msg };
        }
        applyAuthenticatedPayload({
          user: data.user as IamAuthenticatedUserDto,
          csrfToken: typeof data.csrfToken === 'string' ? data.csrfToken : null,
        });
        return { ok: true };
      } catch {
        const msg = 'Unable to reach password update endpoint.';
        setAuthError(msg);
        return { ok: false, error: msg };
      } finally {
        setSubmitting(false);
      }
    },
    [csrfToken, applyAuthenticatedPayload]
  );

  const updateProfile = useCallback(
    async (input: ProfileUpdateInput): Promise<{ ok: boolean; error?: string }> => {
      setSubmitting(true);
      setAuthError(null);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        if (csrfToken) {
          headers['X-CSRF-Token'] = csrfToken;
        }
        const resp = await fetch('/api/auth/me', {
          method: 'PATCH',
          credentials: 'include',
          headers,
          body: JSON.stringify(input),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data?.user) {
          const msg = data?.error || `Profile update failed (HTTP ${resp.status}).`;
          setAuthError(msg);
          return { ok: false, error: msg };
        }
        setUser((prev) =>
          prev
            ? {
                ...prev,
                displayName: data.user.displayName ?? prev.displayName,
                email: data.user.email ?? null,
              }
            : prev
        );
        return { ok: true };
      } catch {
        const msg = 'Unable to reach profile endpoint.';
        setAuthError(msg);
        return { ok: false, error: msg };
      } finally {
        setSubmitting(false);
      }
    },
    [csrfToken]
  );

  const signOut = useCallback(async () => {
    statusRequestSeqRef.current += 1;
    try {
      const headers: Record<string, string> = {};
      if (csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
      }
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers,
      });
    } catch {
      // Clear local auth state regardless
    }
    setUser(null);
    setCsrfToken(null);
    setAuthError(null);
    setProfileModalOpen(false);
    await refreshAuthStatus();
  }, [csrfToken, refreshAuthStatus]);

  const invalidateSession = useCallback(() => {
    statusRequestSeqRef.current += 1;
    setUser(null);
    setCsrfToken(null);
    setProfileModalOpen(false);
  }, []);

  const authenticated = Boolean(user);

  const permissionSet = useMemo(() => {
    return new Set<string>(user?.permissions ?? []);
  }, [user?.permissions]);

  const hasPermission = useCallback(
    (permission: string): boolean => {
      if (!user) return false;
      if (user.isSuperAdmin) return true;
      return permissionSet.has(permission);
    },
    [user, permissionSet]
  );

  const hasAnyPermission = useCallback(
    (permissions: readonly string[]): boolean => {
      if (!user) return false;
      if (permissions.length === 0) return true;
      if (user.isSuperAdmin) return true;
      return permissions.some((p) => permissionSet.has(p));
    },
    [user, permissionSet]
  );

  const authHeaders = useMemo<Record<string, string> | null>(() => {
    if (!authenticated) return null;
    const headers: Record<string, string> = {};
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    return headers;
  }, [authenticated, csrfToken]);

  const authToken = useMemo<string | null>(() => {
    if (!authenticated || !user) return null;
    return user.sessionId;
  }, [authenticated, user]);

  const operatorId = user?.username ?? null;

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      authenticated,
      bootstrapped: authStatus?.bootstrapped ?? false,
      requiresBootstrap: authStatus?.requiresBootstrap ?? false,
      setupCompleted: authStatus?.setupCompleted ?? authStatus?.bootstrapped ?? false,
      setupStatus:
        authStatus?.setupStatus ?? (authStatus?.bootstrapped ? 'completed' : 'pending'),
      requiresFirstRunSetup:
        authStatus?.requiresFirstRunSetup ?? authStatus?.requiresBootstrap ?? false,
      pendingSetupUser: pendingSetupCompletion?.user ?? null,
      bootstrapTokenRequired: authStatus?.bootstrapTokenRequired ?? false,
      bootstrapTokenConfigured: authStatus?.bootstrapTokenConfigured ?? false,
      productionMode: authStatus?.productionMode ?? false,
      usernamePolicy: authStatus?.usernamePolicy ?? DEFAULT_USERNAME_POLICY,
      passwordPolicy: authStatus?.passwordPolicy ?? DEFAULT_PASSWORD_POLICY,
      sessionTtlMinutes: authStatus?.sessionTtlMinutes ?? 480,
      csrfToken,
      authToken,
      operatorId,
      authHeaders,
      authStatus,
      loadingStatus,
      submitting,
      authError,
      profileModalOpen,
      openProfileModal: () => {
        setAuthError(null);
        setProfileModalOpen(true);
      },
      closeProfileModal: () => setProfileModalOpen(false),
      authModalOpen: profileModalOpen,
      openAuthModal: () => {
        setAuthError(null);
        setProfileModalOpen(true);
      },
      closeAuthModal: () => setProfileModalOpen(false),
      hasPermission,
      hasAnyPermission,
      refreshAuthStatus,
      validateBootstrapCandidate,
      bootstrapSuperAdmin,
      completeSetupOnboarding,
      signOutFromSetupCompletion,
      login,
      authenticate,
      completePasswordReset,
      changePassword,
      updateProfile,
      signOut,
      invalidateSession,
      clearAuthError: () => setAuthError(null),
    }),
    [
      user,
      authenticated,
      authStatus,
      pendingSetupCompletion,
      csrfToken,
      authToken,
      operatorId,
      authHeaders,
      loadingStatus,
      submitting,
      authError,
      profileModalOpen,
      hasPermission,
      hasAnyPermission,
      refreshAuthStatus,
      validateBootstrapCandidate,
      bootstrapSuperAdmin,
      completeSetupOnboarding,
      signOutFromSetupCompletion,
      login,
      authenticate,
      completePasswordReset,
      changePassword,
      updateProfile,
      signOut,
      invalidateSession,
    ]
  );

  return (
    <OperatorAuthContext.Provider value={value}>{children}</OperatorAuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(OperatorAuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside OperatorAuthProvider');
  }
  return ctx;
}

export const useOperatorAuth = useAuth;
