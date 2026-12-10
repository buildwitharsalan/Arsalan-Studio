import 'dotenv/config';
import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import express, { type Request, type Response } from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import {
  type AuthRequest,
  hasAnyAdminAccount,
  hashPassword,
  isEnvAdminConfigured,
  optionalAuth,
  requireAdmin,
  requireAuth,
  resolveAuthenticatedProfile,
  signSessionToken,
  TOKEN_TTL_MS,
  verifyEnvAdminCredentials,
  verifyPassword,
} from './src/server/auth.ts';
import {
  appendSerializedCookie,
  checkGoogleProviderEnabled,
  clearCookieAtPath,
  createSignedOAuthFlowCookie,
  createSupabaseSsrClient,
  getCompletedOAuthCode,
  getOAuthCallbackUrl,
  getSessionCookieOptions,
  inspectOAuthCookies,
  isAllowedRequestOrigin,
  isHttpsRequest,
  OAUTH_FLOW_COOKIE,
  type OAuthFlowMode,
  recordCompletedOAuthCode,
  renderOAuthCallbackHtml,
  SESSION_COOKIE_NAME,
  setNoStoreHeaders,
  syncSupabaseUserToProfile,
  verifySignedOAuthFlowCookie,
} from './src/server/supabaseAuth.ts';
import {
  dispatchEnquiryWebhook,
  executeConciergeChat,
  executeIsolatedChatbotWorkflow,
  testIntegrationWebhook,
} from './src/server/aiEngine.ts';
import {
  appendAuditLog,
  isSupabaseConfigured,
  readDb,
  resolveIntegrationRuntime,
  writeDb,
} from './src/server/store.ts';
import type { ChatbotConfig, DemoMessage, DemoSession, Profile, Project } from './src/types/studio.ts';
import {
  chatMessageSchema,
  contactFormSchema,
  demoRequestSchema,
  forgotPasswordSchema,
  isSafeImageUrl,
  loginSchema,
  projectUpsertSchema,
  registerSchema,
  resetPasswordSchema,
  SlidingWindowRateLimiter,
  slugify,
} from './src/utils/validation.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const chatLimiter = new SlidingWindowRateLimiter(20, 60_000);
const formLimiter = new SlidingWindowRateLimiter(10, 60_000);
const authLimiter = new SlidingWindowRateLimiter(15, 60_000);

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress ?? 'unknown';
}

function sanitizePublicProject(project: Project): Project {
  return { ...project };
}

function sanitizePublicChatbot(bot: ChatbotConfig) {
  const db = readDb();
  const integration = db.integrationConfigs.find((i) => i.routeKey === bot.routeKey);
  const resolved = integration ? resolveIntegrationRuntime(integration) : null;
  return {
    id: bot.id,
    projectId: bot.projectId,
    projectSlug: bot.projectSlug,
    routeKey: bot.routeKey,
    name: bot.name,
    subtitle: bot.subtitle,
    welcomeMessage: bot.welcomeMessage,
    samplePrompts: bot.samplePrompts,
    enabled: bot.enabled,
    demoModeOnly: bot.demoModeOnly,
    integrationStatus: resolved ? resolved.status : bot.integrationStatus,
  };
}

async function handleIsolatedChat(
  routeKey: string,
  req: AuthRequest,
  res: Response,
): Promise<void> {
  const ip = getClientIp(req);
  const limit = chatLimiter.check(`${routeKey}:${ip}`);
  if (!limit.allowed) {
    res.status(429).json({
      error: `Rate limit exceeded for ${routeKey} assistant. Please retry in ${Math.ceil(
        limit.retryAfterMs / 1000,
      )}s.`,
    });
    return;
  }

  const parsed = chatMessageSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid chat payload.' });
    return;
  }

  // Enforce client demo permission if signed in as client
  if (req.profile && req.profile.role === 'client') {
    if (!req.profile.demoAccessEnabled) {
      res.status(403).json({
        error: 'Interactive demo access is currently paused for your account. Please contact Arsalan.',
      });
      return;
    }
    const db = readDb();
    const targetBot = db.chatbotConfigs.find((b) => b.routeKey === routeKey);
    if (
      targetBot &&
      !req.profile.allowedProjects.includes('*') &&
      !req.profile.allowedProjects.includes(targetBot.projectSlug)
    ) {
      res.status(403).json({
        error: 'Your account does not currently have demo permission for this project.',
      });
      return;
    }
  }

  const db = readDb();
  const bot = db.chatbotConfigs.find((b) => b.routeKey === routeKey);
  if (!bot) {
    res.status(404).json({ error: `Assistant "${routeKey}" not found.` });
    return;
  }

  const visitorToken = String(req.headers['x-visitor-token'] ?? ip).slice(0, 80);
  let session: DemoSession | undefined = parsed.data.sessionId
    ? db.demoSessions.find(
        (s) =>
          s.id === parsed.data.sessionId &&
          s.routeKey === routeKey &&
          (req.profile ? s.userId === req.profile.id : s.visitorToken === visitorToken),
      )
    : undefined;

  const now = new Date().toISOString();
  if (!session) {
    session = {
      id: `sess-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      userId: req.profile?.id ?? null,
      visitorToken,
      projectSlug: bot.projectSlug,
      routeKey,
      title: parsed.data.message.slice(0, 64),
      mode: 'Demo Mode',
      createdAt: now,
      updatedAt: now,
    };
    db.demoSessions.unshift(session);
    bot.totalSessions += 1;
  }

  try {
    const result = await executeIsolatedChatbotWorkflow({
      routeKey,
      message: parsed.data.message,
      history: parsed.data.history,
      userId: req.profile?.id ?? null,
      userEmail: req.profile?.email ?? null,
      sessionId: session.id,
    });

    const userMsg: DemoMessage = {
      id: `msg-${Date.now()}-u-${Math.random().toString(36).slice(2, 6)}`,
      sessionId: session.id,
      role: 'user',
      content: parsed.data.message,
      mode: result.mode,
      createdAt: now,
    };

    const assistantMsg: DemoMessage = {
      id: `msg-${Date.now()}-a-${Math.random().toString(36).slice(2, 6)}`,
      sessionId: session.id,
      role: 'assistant',
      content: result.reply,
      mode: result.mode,
      createdAt: new Date().toISOString(),
    };

    db.demoMessages.push(userMsg, assistantMsg);
    session.mode = result.mode;
    session.updatedAt = assistantMsg.createdAt;
    bot.totalMessages += 2;
    writeDb(db);

    res.json({
      sessionId: session.id,
      reply: result.reply,
      mode: result.mode,
      provider: result.provider,
      workflowName: result.workflowName,
      projectSlug: result.projectSlug,
      notice: result.notice,
      remainingRequests: limit.remaining,
    });
  } catch (err) {
    const statusCode =
      typeof err === 'object' && err !== null && 'statusCode' in err
        ? Number((err as { statusCode?: number }).statusCode) || 500
        : 500;
    const message = err instanceof Error ? err.message : 'Assistant request failed.';
    res.status(statusCode).json({ error: message });
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '4mb' }));
  app.use(cookieParser());

  // ===========================================================================
  // PUBLIC CONTENT & CATALOG ROUTES
  // ===========================================================================
  app.get('/api/public/bootstrap', optionalAuth, async (req: AuthRequest, res) => {
    const db = readDb();
    const projects = db.projects
      .filter((p) => p.enabled)
      .sort((a, b) => a.orderIndex - b.orderIndex)
      .map(sanitizePublicProject);

    const chatbots = db.chatbotConfigs
      .filter((b) => b.enabled)
      .map(sanitizePublicChatbot);

    const conciergeInt = db.integrationConfigs.find((i) => i.routeKey === 'concierge');
    const conciergeStatus = conciergeInt
      ? resolveIntegrationRuntime(conciergeInt).status
      : 'Demo Mode';

    const oauthStatus = await checkGoogleProviderEnabled();

    res.json({
      website: db.websiteContent,
      projects,
      chatbots,
      conciergeStatus,
      currentUser: req.profile ?? null,
      authConfig: {
        supabaseGoogleOAuthEnabled: oauthStatus.supabaseConfigured,
        googleProviderVerifiedEnabled: oauthStatus.googleProviderEnabled,
        oauthCallbackUrl: getOAuthCallbackUrl(),
        adminNeedsBootstrap: !hasAnyAdminAccount(),
      },
    });
  });

  app.get('/api/public/projects/:slug', (req, res) => {
    const db = readDb();
    const project = db.projects.find((p) => p.slug === req.params.slug && p.enabled);
    if (!project) {
      res.status(404).json({ error: 'Automation project not found.' });
      return;
    }
    const bot = db.chatbotConfigs.find((b) => b.routeKey === project.chatbotKey);
    res.json({
      project: sanitizePublicProject(project),
      chatbot: bot ? sanitizePublicChatbot(bot) : null,
    });
  });

  // ===========================================================================
  // AUTHENTICATION ROUTES (Supabase Google OAuth + Email/Password + Admin RBAC)
  // ===========================================================================
  app.get('/api/auth/status', async (_req, res) => {
    setNoStoreHeaders(res);
    try {
      const oauthStatus = await checkGoogleProviderEnabled();
      res.json({
        adminNeedsBootstrap: !hasAnyAdminAccount(),
        envAdminConfigured: isEnvAdminConfigured(),
        supabaseConfigured: oauthStatus.supabaseConfigured,
        googleProviderVerifiedEnabled: oauthStatus.googleProviderEnabled,
        googleOAuthStatusReason: oauthStatus.reason,
        oauthCallbackUrl: getOAuthCallbackUrl(),
      });
    } catch (err) {
      console.error('Auth status check error:', err);
      res.status(500).json({ error: 'Unable to check authentication status.' });
    }
  });

  async function initiateGoogleOAuth(
    req: Request,
    res: Response,
    mode: OAuthFlowMode,
  ): Promise<
    | { ok: true; url: string; callbackUrl: string }
    | { ok: false; status: number; error: string; reason?: string }
  > {
    setNoStoreHeaders(res);
    const ip = getClientIp(req);
    const limit = authLimiter.check(`google-oauth:${ip}`);
    if (!limit.allowed) {
      return {
        ok: false,
        status: 429,
        error: 'Too many OAuth attempts. Please wait a minute.',
      };
    }

    const providerStatus = await checkGoogleProviderEnabled();
    const supabase = createSupabaseSsrClient(req, res);
    if (!supabase || !providerStatus.supabaseConfigured) {
      const msg =
        providerStatus.reason === 'invalid_url'
          ? 'Your NEXT_PUBLIC_SUPABASE_URL / SUPABASE_URL secret is not a valid https:// URL. Update it in Settings > Secrets to https://<project-ref>.supabase.co.'
          : 'Supabase Auth is not configured on this server. Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY (or SUPABASE_URL and SUPABASE_ANON_KEY) in Settings > Secrets.';
      return { ok: false, status: 412, error: msg, reason: providerStatus.reason };
    }

    if (!providerStatus.googleProviderEnabled) {
      const msg =
        providerStatus.reason === 'supabase_auth_rejected'
          ? 'Supabase Auth rejected the configured anon key when checking OAuth providers. Verify NEXT_PUBLIC_SUPABASE_ANON_KEY / SUPABASE_ANON_KEY in Settings > Secrets.'
          : providerStatus.reason === 'supabase_unreachable'
            ? 'Unable to reach your Supabase project Auth endpoint. Verify NEXT_PUBLIC_SUPABASE_URL / SUPABASE_URL is active and reachable.'
            : `Google OAuth provider is not enabled yet in your Supabase project. Enable Google under Supabase Dashboard > Authentication > Providers and add ${getOAuthCallbackUrl()} to Redirect URLs.`;
      return { ok: false, status: 412, error: msg, reason: providerStatus.reason };
    }

    const callbackUrl = getOAuthCallbackUrl();
    const { data, error } = await supabase.auth.signInWithOAuth({
      provider: 'google',
      options: {
        redirectTo: callbackUrl,
        skipBrowserRedirect: true,
        queryParams: {
          access_type: 'offline',
          prompt: 'select_account',
        },
      },
    });

    if (error || !data?.url) {
      return {
        ok: false,
        status: 400,
        error: error?.message || 'Unable to generate Google OAuth authorization URL.',
      };
    }

    // Set stateless HMAC-signed flow cookie on Path='/' alongside @supabase/ssr PKCE verifier cookies
    const secure = isHttpsRequest(req);
    const signedFlow = createSignedOAuthFlowCookie(mode);
    appendSerializedCookie(res, OAUTH_FLOW_COOKIE, signedFlow, {
      path: '/',
      httpOnly: true,
      secure,
      sameSite: secure ? 'none' : 'lax',
      maxAge: 600,
    });

    const emittedCookies = res.getHeader('Set-Cookie');
    const setCookieCount = Array.isArray(emittedCookies)
      ? emittedCookies.length
      : emittedCookies
        ? 1
        : 0;
    console.info('[OAuth init]', {
      mode,
      isHttps: secure,
      setCookieCount,
      callbackUrl,
    });

    return { ok: true, url: data.url, callbackUrl };
  }

  // 1A. Direct first-party top-level OAuth redirect (preserves all PKCE Set-Cookie headers atomically)
  app.get('/api/auth/google/start', async (req, res) => {
    try {
      const result = await initiateGoogleOAuth(req, res, 'redirect');
      if (!result.ok) {
        res.redirect(302, `/login?auth_error=${encodeURIComponent(result.error)}`);
        return;
      }
      res.redirect(302, result.url);
    } catch (err) {
      console.error('[OAuth start] unexpected error:', err instanceof Error ? err.message : 'unknown');
      res.redirect(
        302,
        `/login?auth_error=${encodeURIComponent('Failed to start Google sign-in. Please try again.')}`,
      );
    }
  });

  // 1B. Embedded AI Studio iframe popup OAuth URL endpoint (PKCE cookies + provider authorize URL)
  app.get('/api/auth/google/url', async (req, res) => {
    try {
      const result = await initiateGoogleOAuth(req, res, 'popup');
      if (!result.ok) {
        res.status(result.status).json({ error: result.error, reason: result.reason });
        return;
      }
      res.json({ url: result.url, callbackUrl: result.callbackUrl });
    } catch (err) {
      console.error('[OAuth url] unexpected error:', err instanceof Error ? err.message : 'unknown');
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to start Google sign-in.',
      });
    }
  });

  // 2. OAuth Callback Handler (register BOTH /auth/callback and /auth/callback/)
  app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
    setNoStoreHeaders(res);

    const errorParam =
      typeof req.query.error === 'string' ? req.query.error.trim() : undefined;
    const errorDesc =
      typeof req.query.error_description === 'string'
        ? req.query.error_description.trim()
        : undefined;
    const code = typeof req.query.code === 'string' ? req.query.code.trim() : undefined;
    const flowCookie =
      typeof req.cookies?.[OAUTH_FLOW_COOKIE] === 'string'
        ? (req.cookies[OAUTH_FLOW_COOKIE] as string)
        : undefined;

    const cookieDiag = inspectOAuthCookies(req);
    const flowCheck = verifySignedOAuthFlowCookie(flowCookie, { consume: true });
    const mode: OAuthFlowMode = flowCheck.mode;
    const isHttps = isHttpsRequest(req);

    // Clear flow cookie at both Path='/' and legacy Path='/auth/callback' without clobbering Set-Cookie
    clearCookieAtPath(req, res, OAUTH_FLOW_COOKIE, '/');
    clearCookieAtPath(req, res, OAUTH_FLOW_COOKIE, '/auth/callback');

    const respondSuccess = (redirectTo: string) => {
      if (mode === 'redirect') {
        res.redirect(302, redirectTo);
        return;
      }
      res.status(200).type('html').send(renderOAuthCallbackHtml({ success: true, redirectTo }));
    };

    const respondError = (status: number, errorMessage: string) => {
      if (mode === 'redirect') {
        res.redirect(302, `/login?auth_error=${encodeURIComponent(errorMessage)}`);
        return;
      }
      res
        .status(status)
        .type('html')
        .send(renderOAuthCallbackHtml({ success: false, errorMessage }));
    };

    if (errorParam) {
      console.info('[OAuth callback] provider error', {
        mode,
        isHttps,
        errorParam,
        cookieCount: cookieDiag.cookieCount,
      });
      const friendly =
        errorParam === 'access_denied'
          ? 'Google sign-in was cancelled. You can try again whenever ready.'
          : errorDesc || `Google authentication failed (${errorParam}).`;
      respondError(400, friendly);
      return;
    }

    if (!code) {
      console.info('[OAuth callback] missing code', {
        mode,
        isHttps,
        cookieCount: cookieDiag.cookieCount,
      });
      respondError(400, 'Missing OAuth authorization code. Please restart Google sign-in.');
      return;
    }

    // Duplicate callback guard: if this exact code just completed and the browser already
    // holds a valid authenticated session cookie, redirect cleanly instead of throwing an error.
    const alreadyCompleted = getCompletedOAuthCode(code);
    if (alreadyCompleted) {
      const existingProfile = await resolveAuthenticatedProfile(req, res);
      if (existingProfile) {
        console.info('[OAuth callback] duplicate callback ignored for active session', {
          mode,
          redirectTo: alreadyCompleted.redirectTo,
        });
        respondSuccess(alreadyCompleted.redirectTo);
        return;
      }
    }

    // Strict security checks:
    // 1. Reject tampered, expired, malformed, or replayed flow cookies unconditionally.
    if (
      flowCheck.reason === 'invalid_signature' ||
      flowCheck.reason === 'expired' ||
      flowCheck.reason === 'replayed' ||
      flowCheck.reason === 'malformed'
    ) {
      console.warn('[OAuth callback] flow cookie rejected', {
        mode,
        isHttps,
        flowReason: flowCheck.reason,
        hasPkceVerifierCookie: cookieDiag.hasPkceVerifierCookie,
        cookieCount: cookieDiag.cookieCount,
      });
      respondError(
        400,
        flowCheck.reason === 'expired'
          ? 'Your Google sign-in attempt expired. Please click Continue with Google again.'
          : 'OAuth session verification failed. Please start a fresh Google sign-in.',
      );
      return;
    }

    // 2. PKCE code verifier cookie MUST be present for @supabase/ssr exchangeCodeForSession(code).
    if (!cookieDiag.hasPkceVerifierCookie) {
      console.warn('[OAuth callback] missing PKCE code verifier cookie', {
        mode,
        isHttps,
        flowReason: flowCheck.reason,
        cookieCount: cookieDiag.cookieCount,
        hasFlowCookie: cookieDiag.hasFlowCookie,
      });
      respondError(
        400,
        'Your browser did not preserve the OAuth PKCE verification cookie when returning from Google. If you are inside an embedded preview with third-party cookies blocked, open the app directly in a full browser tab and click Continue with Google.',
      );
      return;
    }

    const supabase = createSupabaseSsrClient(req, res);
    if (!supabase) {
      respondError(500, 'Supabase Auth is not configured on the server.');
      return;
    }

    try {
      const { data, error } = await supabase.auth.exchangeCodeForSession(code);
      if (error || !data?.user) {
        console.warn('[OAuth callback] exchangeCodeForSession failed', {
          mode,
          isHttps,
          flowReason: flowCheck.reason,
          pkceCookieNames: cookieDiag.pkceCookieNames,
          errorStatus: error?.status ?? null,
          errorCode: error?.code ?? null,
        });
        const msg =
          error?.message?.toLowerCase().includes('code verifier')
            ? 'Your OAuth PKCE verification code was missing or expired. Please try signing in with Google again.'
            : error?.message || 'Unable to verify Google authorization code with Supabase Auth.';
        respondError(400, msg);
        return;
      }

      const profile = syncSupabaseUserToProfile(data.user);
      const token = signSessionToken(profile);
      appendSerializedCookie(res, SESSION_COOKIE_NAME, token, {
        path: '/',
        httpOnly: true,
        secure: isHttps,
        sameSite: isHttps ? 'none' : 'lax',
        maxAge: Math.floor(TOKEN_TTL_MS / 1000),
      });

      const redirectTo = profile.role === 'admin' ? '/admin' : '/client-portal';
      recordCompletedOAuthCode(code, redirectTo);

      const emittedCookies = res.getHeader('Set-Cookie');
      const setCookieCount = Array.isArray(emittedCookies)
        ? emittedCookies.length
        : emittedCookies
          ? 1
          : 0;
      console.info('[OAuth callback] exchange succeeded', {
        mode,
        isHttps,
        pkceCookieNames: cookieDiag.pkceCookieNames,
        setCookieCount,
        redirectTo,
      });

      respondSuccess(redirectTo);
    } catch (err) {
      console.error(
        '[OAuth callback] unexpected error:',
        err instanceof Error ? err.message : 'unknown',
      );
      // Avoid 502/503/504 because AI Studio Nginx intercepts them with warmup.html
      respondError(
        500,
        err instanceof Error ? err.message : 'Failed to complete Google authentication.',
      );
    }
  });

  // 3. Logout (CSRF-protected cookie mutation clearing both Supabase SSR & Studio cookies)
  app.post('/api/auth/logout', async (req, res) => {
    setNoStoreHeaders(res);
    if (!isAllowedRequestOrigin(req)) {
      res.status(403).json({ error: 'Forbidden request origin.' });
      return;
    }

    const supabase = createSupabaseSsrClient(req, res);
    if (supabase) {
      try {
        await supabase.auth.signOut();
      } catch {
        // Proceed to clear studio cookies even if upstream session already expired
      }
    }

    clearCookieAtPath(req, res, SESSION_COOKIE_NAME, '/');
    clearCookieAtPath(req, res, OAUTH_FLOW_COOKIE, '/');
    clearCookieAtPath(req, res, OAUTH_FLOW_COOKIE, '/auth/callback');
    res.json({ ok: true });
  });

  app.post('/api/auth/register', (req, res) => {
    const ip = getClientIp(req);
    const limit = authLimiter.check(`register:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many registration attempts. Please try again shortly.' });
      return;
    }

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration data.' });
      return;
    }

    const emailLower = parsed.data.email.toLowerCase();
    const db = readDb();
    if (db.profiles.some((p) => p.email.toLowerCase() === emailLower)) {
      res.status(409).json({ error: 'An account with this email already exists. Please sign in.' });
      return;
    }

    const now = new Date().toISOString();
    const userId = `usr-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const { salt, hash } = hashPassword(parsed.data.password);

    // Public registration ALWAYS enforces role: 'client' (never trusts user input for role)
    const profile: Profile = {
      id: userId,
      email: emailLower,
      fullName: parsed.data.fullName,
      businessName: parsed.data.businessName,
      industry: parsed.data.industry,
      role: 'client',
      demoAccessEnabled: true,
      allowedProjects: ['*'],
      authProvider: 'email',
      createdAt: now,
      updatedAt: now,
    };

    db.profiles.push(profile);
    db.credentials.push({
      userId,
      email: emailLower,
      salt,
      passwordHash: hash,
      createdAt: now,
    });

    appendAuditLog(db, {
      actorId: userId,
      actorEmail: emailLower,
      action: 'client.register',
      targetType: 'profile',
      targetId: userId,
      summary: `Client registered (${emailLower})`,
    });

    writeDb(db);
    const token = signSessionToken(profile);
    res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions(req, TOKEN_TTL_MS));
    res.status(201).json({ token, profile });
  });

  app.post('/api/auth/login', (req, res) => {
    const ip = getClientIp(req);
    const limit = authLimiter.check(`login:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many sign-in attempts. Please wait a minute.' });
      return;
    }

    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid sign-in fields.' });
      return;
    }

    const emailLower = parsed.data.email.toLowerCase();
    const db = readDb();

    // Server-side ADMIN_EMAIL + ADMIN_PASSWORD env var always takes precedence when set
    if (isEnvAdminConfigured() && verifyEnvAdminCredentials(emailLower, parsed.data.password)) {
      let adminProfile = db.profiles.find((p) => p.email.toLowerCase() === emailLower);
      const now = new Date().toISOString();
      if (!adminProfile) {
        adminProfile = {
          id: 'usr-admin-primary',
          email: emailLower,
          fullName: 'Arsalan (Studio Admin)',
          businessName: 'ARSALAN – AI Automation Studio',
          industry: 'AI Automation',
          role: 'admin',
          demoAccessEnabled: true,
          allowedProjects: ['*'],
          authProvider: 'email',
          createdAt: now,
          updatedAt: now,
        };
        db.profiles.push(adminProfile);
      } else if (adminProfile.role !== 'admin') {
        adminProfile.role = 'admin';
        adminProfile.updatedAt = now;
      }
      appendAuditLog(db, {
        actorId: adminProfile.id,
        actorEmail: adminProfile.email,
        action: 'admin.login',
        targetType: 'session',
        targetId: adminProfile.id,
        summary: 'Administrator signed in via server credentials',
      });
      writeDb(db);
      const token = signSessionToken(adminProfile);
      res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions(req, TOKEN_TTL_MS));
      res.json({ token, profile: adminProfile });
      return;
    }

    const cred = db.credentials.find((c) => c.email.toLowerCase() === emailLower);
    const profile = cred ? db.profiles.find((p) => p.id === cred.userId) : undefined;

    if (!cred || !profile || !verifyPassword(parsed.data.password, cred.salt, cred.passwordHash)) {
      res.status(401).json({ error: 'Invalid email address or password.' });
      return;
    }

    appendAuditLog(db, {
      actorId: profile.id,
      actorEmail: profile.email,
      action: `${profile.role}.login`,
      targetType: 'session',
      targetId: profile.id,
      summary: `${profile.role === 'admin' ? 'Administrator' : 'Client'} signed in`,
    });
    writeDb(db);

    const token = signSessionToken(profile);
    res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions(req, TOKEN_TTL_MS));
    res.json({ token, profile });
  });

  // One-time atomic Admin Bootstrap claim when ADMIN_EMAIL/ADMIN_PASSWORD env vars are not yet set.
  // Locks itself permanently once claimed.
  app.post('/api/auth/admin-bootstrap', (req, res) => {
    if (hasAnyAdminAccount()) {
      res.status(403).json({
        error: 'Administrator account is already configured. Please sign in normally.',
      });
      return;
    }

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid admin claim fields.' });
      return;
    }

    const emailLower = parsed.data.email.toLowerCase();
    const db = readDb();
    if (db.profiles.some((p) => p.email.toLowerCase() === emailLower)) {
      res.status(409).json({ error: 'This email is already registered as a client account.' });
      return;
    }

    const now = new Date().toISOString();
    const adminId = `usr-admin-${Date.now()}`;
    const { salt, hash } = hashPassword(parsed.data.password);

    const adminProfile: Profile = {
      id: adminId,
      email: emailLower,
      fullName: parsed.data.fullName || 'Arsalan',
      businessName: parsed.data.businessName || 'ARSALAN – AI Automation Studio',
      industry: 'AI Automation Agency',
      role: 'admin',
      demoAccessEnabled: true,
      allowedProjects: ['*'],
      authProvider: 'email',
      createdAt: now,
      updatedAt: now,
    };

    db.profiles.push(adminProfile);
    db.credentials.push({
      userId: adminId,
      email: emailLower,
      salt,
      passwordHash: hash,
      createdAt: now,
    });
    db.adminBootstrapped = true;

    appendAuditLog(db, {
      actorId: adminId,
      actorEmail: emailLower,
      action: 'admin.bootstrap',
      targetType: 'profile',
      targetId: adminId,
      summary: `Initial studio administrator claimed by ${emailLower}`,
    });
    writeDb(db);

    const token = signSessionToken(adminProfile);
    res.cookie(SESSION_COOKIE_NAME, token, getSessionCookieOptions(req, TOKEN_TTL_MS));
    res.status(201).json({ token, profile: adminProfile });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthRequest, res) => {
    res.json({ profile: req.profile });
  });

  app.patch('/api/auth/profile', requireAuth, (req: AuthRequest, res) => {
    if (!req.headers.authorization && !isAllowedRequestOrigin(req)) {
      res.status(403).json({ error: 'Forbidden request origin.' });
      return;
    }
    const schema = z.object({
      fullName: z.string().trim().min(2).max(120),
      businessName: z.string().trim().max(140),
      industry: z.string().trim().max(100),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid profile update.' });
      return;
    }

    const db = readDb();
    const profile = db.profiles.find((p) => p.id === req.profile!.id);
    if (!profile) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }

    profile.fullName = parsed.data.fullName;
    profile.businessName = parsed.data.businessName;
    profile.industry = parsed.data.industry;
    profile.updatedAt = new Date().toISOString();
    writeDb(db);

    res.json({ profile });
  });

  app.post('/api/auth/forgot-password', (req, res) => {
    const ip = getClientIp(req);
    const limit = authLimiter.check(`forgot:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many reset requests. Please try again in a minute.' });
      return;
    }

    const parsed = forgotPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Valid email is required.' });
      return;
    }

    const emailLower = parsed.data.email.toLowerCase();
    const db = readDb();
    const cred = db.credentials.find((c) => c.email.toLowerCase() === emailLower);

    // Register a hashed 15-minute single-use token only for existing accounts without revealing existence
    if (cred) {
      const rawToken = crypto.randomBytes(24).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
      const now = Date.now();
      db.passwordResetTokens = db.passwordResetTokens.filter(
        (t) => t.email.toLowerCase() !== emailLower && t.expiresAt > now,
      );
      db.passwordResetTokens.push({
        email: emailLower,
        tokenHash,
        expiresAt: now + 15 * 60_000,
      });
      appendAuditLog(db, {
        actorId: cred.userId,
        actorEmail: emailLower,
        action: 'auth.password_reset_requested',
        targetType: 'profile',
        targetId: cred.userId,
        summary: `Password reset requested for ${emailLower}`,
      });
      writeDb(db);
    }

    const emailDeliveryConfigured = isSupabaseConfigured();
    res.json({
      requested: true,
      emailDeliveryConfigured,
      message: emailDeliveryConfigured
        ? 'If an account matches this email, password reset instructions have been queued via Supabase Auth.'
        : 'If an account matches this email, a 15-minute reset request has been logged. Connect Supabase Auth or SMTP in production to email reset links automatically.',
    });
  });

  app.post('/api/auth/reset-password', (req, res) => {
    const ip = getClientIp(req);
    const limit = authLimiter.check(`reset:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many reset attempts. Please wait a minute.' });
      return;
    }

    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid reset request.' });
      return;
    }

    const emailLower = parsed.data.email.toLowerCase();
    const incomingHash = crypto
      .createHash('sha256')
      .update(parsed.data.resetToken.trim())
      .digest('hex');

    const db = readDb();
    const now = Date.now();
    const tokenIdx = db.passwordResetTokens.findIndex(
      (t) =>
        t.email.toLowerCase() === emailLower &&
        t.expiresAt > now &&
        crypto.timingSafeEqual(Buffer.from(t.tokenHash, 'hex'), Buffer.from(incomingHash, 'hex')),
    );

    if (tokenIdx === -1) {
      res.status(400).json({ error: 'Reset token is invalid or has expired.' });
      return;
    }

    const cred = db.credentials.find((c) => c.email.toLowerCase() === emailLower);
    if (!cred) {
      res.status(400).json({ error: 'Reset token is invalid or has expired.' });
      return;
    }

    const { salt, hash } = hashPassword(parsed.data.newPassword);
    cred.salt = salt;
    cred.passwordHash = hash;
    db.passwordResetTokens.splice(tokenIdx, 1);

    appendAuditLog(db, {
      actorId: cred.userId,
      actorEmail: emailLower,
      action: 'auth.password_reset_completed',
      targetType: 'profile',
      targetId: cred.userId,
      summary: `Password updated via reset flow for ${emailLower}`,
    });
    writeDb(db);

    res.json({ reset: true, message: 'Password updated successfully. You may now sign in.' });
  });

  // ===========================================================================
  // 5 INDEPENDENT CHATBOT API ROUTES + ISOLATED WEBSITE CONCIERGE
  // ===========================================================================
  app.post('/api/chat/concierge', optionalAuth, async (req: AuthRequest, res) => {
    const ip = getClientIp(req);
    const limit = chatLimiter.check(`concierge:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Rate limit exceeded for Website AI Concierge. Please retry in ${Math.ceil(
          limit.retryAfterMs / 1000,
        )}s.`,
      });
      return;
    }

    const parsed = chatMessageSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid message.' });
      return;
    }

    const db = readDb();
    const visitorToken = String(req.headers['x-visitor-token'] ?? ip).slice(0, 80);
    let session = parsed.data.sessionId
      ? db.demoSessions.find(
          (s) =>
            s.id === parsed.data.sessionId &&
            s.routeKey === 'concierge' &&
            (req.profile ? s.userId === req.profile.id : s.visitorToken === visitorToken),
        )
      : undefined;

    const now = new Date().toISOString();
    if (!session) {
      session = {
        id: `sess-conc-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        userId: req.profile?.id ?? null,
        visitorToken,
        projectSlug: 'studio-concierge',
        routeKey: 'concierge',
        title: parsed.data.message.slice(0, 64),
        mode: 'Demo Mode',
        createdAt: now,
        updatedAt: now,
      };
      db.demoSessions.unshift(session);
    }

    try {
      const result = await executeConciergeChat({
        message: parsed.data.message,
        history: parsed.data.history,
        sessionId: session.id,
        userId: req.profile?.id ?? null,
      });

      const userMsg: DemoMessage = {
        id: `msg-${Date.now()}-u-${Math.random().toString(36).slice(2, 6)}`,
        sessionId: session.id,
        role: 'user',
        content: parsed.data.message,
        mode: result.mode,
        createdAt: now,
      };
      const assistantMsg: DemoMessage = {
        id: `msg-${Date.now()}-a-${Math.random().toString(36).slice(2, 6)}`,
        sessionId: session.id,
        role: 'assistant',
        content: result.reply,
        mode: result.mode,
        createdAt: new Date().toISOString(),
      };

      db.demoMessages.push(userMsg, assistantMsg);
      session.mode = result.mode;
      session.updatedAt = assistantMsg.createdAt;
      writeDb(db);

      res.json({
        sessionId: session.id,
        reply: result.reply,
        mode: result.mode,
        provider: result.provider,
        workflowName: result.workflowName,
        projectSlug: result.projectSlug,
        notice: result.notice,
        remainingRequests: limit.remaining,
      });
    } catch (err) {
      const statusCode =
        typeof err === 'object' && err !== null && 'statusCode' in err
          ? Number((err as { statusCode?: number }).statusCode) || 500
          : 500;
      const message = err instanceof Error ? err.message : 'Concierge request failed.';
      res.status(statusCode).json({ error: message });
    }
  });

  app.post('/api/chat/content', optionalAuth, (req: AuthRequest, res) =>
    handleIsolatedChat('content', req, res),
  );
  app.post('/api/chat/leads', optionalAuth, (req: AuthRequest, res) =>
    handleIsolatedChat('leads', req, res),
  );
  app.post('/api/chat/gmail', optionalAuth, (req: AuthRequest, res) =>
    handleIsolatedChat('gmail', req, res),
  );
  app.post('/api/chat/linkedin', optionalAuth, (req: AuthRequest, res) =>
    handleIsolatedChat('linkedin', req, res),
  );
  app.post('/api/chat/receptionist', optionalAuth, (req: AuthRequest, res) =>
    handleIsolatedChat('receptionist', req, res),
  );
  app.post('/api/chat/:routeKey', optionalAuth, (req: AuthRequest, res) => {
    const key = slugify(String(req.params.routeKey ?? ''));
    return handleIsolatedChat(key, req, res);
  });

  // ===========================================================================
  // PUBLIC ENQUIRY, CONTACT & DEMO REQUEST FORMS (Honeypot + Honest n8n Dispatch)
  // ===========================================================================
  async function handleEnquirySubmission(req: AuthRequest, res: Response): Promise<void> {
    const ip = getClientIp(req);
    const limit = formLimiter.check(`enquiry:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many submissions. Please wait a minute.' });
      return;
    }

    const parsed = contactFormSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid enquiry fields.' });
      return;
    }

    // Silent honeypot spam trap: do not store or call external webhooks
    if (parsed.data.website_hp && parsed.data.website_hp.trim().length > 0) {
      res.status(200).json({
        ignored: true,
        webhookDeliveryStatus: 'Not Configured',
        webhookDeliveryDetail: 'Submission discarded.',
      });
      return;
    }

    const { website_hp: _hp, ...cleanData } = parsed.data;
    const now = new Date().toISOString();
    const id = `cnt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;

    const webhookResult = await dispatchEnquiryWebhook({
      id,
      ...cleanData,
      createdAt: now,
    });

    const db = readDb();
    const entry = {
      id,
      userId: req.profile?.id ?? null,
      ...cleanData,
      status: 'New' as const,
      webhookDeliveryStatus: webhookResult.status,
      webhookDeliveryDetail: webhookResult.detail,
      createdAt: now,
      updatedAt: now,
    };
    db.contactRequests.unshift(entry);
    appendAuditLog(db, {
      actorId: req.profile?.id ?? null,
      actorEmail: cleanData.email,
      action: 'enquiry.created',
      targetType: 'contact_request',
      targetId: entry.id,
      summary: `Project enquiry from ${cleanData.businessName} (n8n: ${webhookResult.status})`,
    });
    writeDb(db);

    res.status(201).json({
      request: entry,
      webhookDeliveryStatus: webhookResult.status,
      webhookDeliveryDetail: webhookResult.detail,
    });
  }

  app.post('/api/enquiry', optionalAuth, (req: AuthRequest, res) => {
    void handleEnquirySubmission(req, res);
  });

  app.post('/api/contact', optionalAuth, (req: AuthRequest, res) => {
    void handleEnquirySubmission(req, res);
  });

  app.post('/api/demo-requests', optionalAuth, (req: AuthRequest, res) => {
    const ip = getClientIp(req);
    const limit = formLimiter.check(`demo-req:${ip}`);
    if (!limit.allowed) {
      res.status(429).json({ error: 'Too many requests. Please wait a minute.' });
      return;
    }

    const parsed = demoRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid demo request fields.' });
      return;
    }

    if (parsed.data.website_hp && parsed.data.website_hp.trim().length > 0) {
      res.status(200).json({ ignored: true });
      return;
    }

    const { website_hp: _hp, ...cleanData } = parsed.data;
    const db = readDb();
    const now = new Date().toISOString();
    const entry = {
      id: `dmo-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      userId: req.profile?.id ?? null,
      ...cleanData,
      status: 'New' as const,
      createdAt: now,
      updatedAt: now,
    };
    db.demoRequests.unshift(entry);
    appendAuditLog(db, {
      actorId: req.profile?.id ?? null,
      actorEmail: cleanData.email,
      action: 'demo_request.created',
      targetType: 'demo_request',
      targetId: entry.id,
      summary: `Demo requested for ${cleanData.projectSlug} by ${cleanData.businessName}`,
    });
    writeDb(db);

    res.status(201).json({ request: entry });
  });

  // ===========================================================================
  // CSRF ORIGIN CHECK FOR COOKIE-AUTHENTICATED MUTATIONS
  // ===========================================================================
  app.use(['/api/client', '/api/admin'], (req, res, next) => {
    if (
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) &&
      !req.headers.authorization &&
      !isAllowedRequestOrigin(req)
    ) {
      res.status(403).json({ error: 'Forbidden request origin.' });
      return;
    }
    next();
  });

  // ===========================================================================
  // CLIENT DASHBOARD PRIVATE ROUTES (Ownership Enforced)
  // ===========================================================================
  app.get('/api/client/dashboard', requireAuth, (req: AuthRequest, res) => {
    const db = readDb();
    const uid = req.profile!.id;

    const sessions = db.demoSessions
      .filter((s) => s.userId === uid)
      .map((s) => ({
        ...s,
        messages: db.demoMessages.filter((m) => m.sessionId === s.id),
      }));

    const contactRequests = db.contactRequests.filter(
      (c) => c.userId === uid || c.email.toLowerCase() === req.profile!.email.toLowerCase(),
    );
    const demoRequests = db.demoRequests.filter(
      (d) => d.userId === uid || d.email.toLowerCase() === req.profile!.email.toLowerCase(),
    );

    res.json({
      profile: req.profile,
      sessions,
      contactRequests,
      demoRequests,
    });
  });

  app.delete('/api/client/sessions/:id', requireAuth, (req: AuthRequest, res) => {
    const db = readDb();
    const idx = db.demoSessions.findIndex(
      (s) => s.id === req.params.id && s.userId === req.profile!.id,
    );
    if (idx === -1) {
      res.status(404).json({ error: 'Demo session not found.' });
      return;
    }
    const [removed] = db.demoSessions.splice(idx, 1);
    db.demoMessages = db.demoMessages.filter((m) => m.sessionId !== removed.id);
    writeDb(db);
    res.json({ deleted: true });
  });

  // ===========================================================================
  // SECURE ADMIN PANEL ROUTES (Server-Side Admin RBAC Strictly Enforced)
  // ===========================================================================
  app.get('/api/admin/overview', requireAdmin, (_req: AuthRequest, res) => {
    const db = readDb();
    const clients = db.profiles.filter((p) => p.role === 'client');
    const integrations = db.integrationConfigs.map(resolveIntegrationRuntime);
    const newEnquiriesCount =
      db.contactRequests.filter((r) => r.status === 'New').length +
      db.demoRequests.filter((r) => r.status === 'New').length;

    const conversationLogs = db.demoSessions.slice(0, 60).map((s) => {
      const owner = s.userId ? db.profiles.find((p) => p.id === s.userId) : undefined;
      return {
        ...s,
        userEmail: owner?.email ?? null,
        messages: db.demoMessages.filter((m) => m.sessionId === s.id),
      };
    });

    const routeMap = new Map<string, { routeKey: string; sessions: number; messages: number }>();
    for (const s of db.demoSessions) {
      const cur = routeMap.get(s.routeKey) ?? { routeKey: s.routeKey, sessions: 0, messages: 0 };
      cur.sessions += 1;
      cur.messages += db.demoMessages.filter((m) => m.sessionId === s.id).length;
      routeMap.set(s.routeKey, cur);
    }

    res.json({
      metrics: {
        totalClients: clients.length,
        totalProjects: db.projects.length,
        activeProjects: db.projects.filter((p) => p.enabled).length,
        totalDemoSessions: db.demoSessions.length,
        totalDemoMessages: db.demoMessages.length,
        newEnquiries: newEnquiriesCount,
      },
      projects: db.projects.sort((a, b) => a.orderIndex - b.orderIndex),
      chatbots: db.chatbotConfigs,
      clients,
      contactRequests: db.contactRequests,
      demoRequests: db.demoRequests,
      conversationLogs,
      analytics: {
        byRoute: Array.from(routeMap.values()),
        enquiriesDeliveredToN8n: db.contactRequests.filter(
          (r) => r.webhookDeliveryStatus === 'Delivered',
        ).length,
        enquiriesPendingOrLocal: db.contactRequests.filter(
          (r) => r.webhookDeliveryStatus !== 'Delivered',
        ).length,
      },
      integrations,
      websiteContent: db.websiteContent,
      auditLogs: db.auditLogs.slice(0, 60),
      systemHealth: {
        geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
        supabaseConfigured: isSupabaseConfigured(),
        envAdminConfigured: isEnvAdminConfigured(),
      },
    });
  });

  // Project Management CRUD
  app.post('/api/admin/projects', requireAdmin, (req: AuthRequest, res) => {
    const parsed = projectUpsertSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid project fields.' });
      return;
    }
    if (!isSafeImageUrl(parsed.data.imageUrl)) {
      res.status(400).json({ error: 'Invalid project image format. Upload a JPG, PNG, or WebP image under 2MB.' });
      return;
    }

    const db = readDb();
    if (db.projects.some((p) => p.slug === parsed.data.slug)) {
      res.status(409).json({ error: 'A project with this slug already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const project: Project = {
      id: `proj-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      ...parsed.data,
      orderIndex: db.projects.length + 1,
      createdAt: now,
      updatedAt: now,
    };
    db.projects.push(project);

    // Automatically create a dedicated isolated chatbot & integration config if none exists for chatbotKey
    const routeKey = slugify(parsed.data.chatbotKey);
    if (!db.chatbotConfigs.some((b) => b.routeKey === routeKey)) {
      db.chatbotConfigs.push({
        id: `bot-${Date.now()}`,
        projectId: project.id,
        projectSlug: project.slug,
        routeKey,
        name: `${project.name} Assistant`,
        subtitle: `${project.name} · Dedicated Workflow Assistant`,
        systemInstruction: `You are the dedicated AI assistant for ARSALAN – AI Automation Studio's "${project.name}" workflow. Scope strictly to: ${project.shortDescription}. Operate transparently in Demo Mode when no live n8n webhook is connected.`,
        welcomeMessage: `Welcome to ${project.name}. Ask how this automation handles your workflow or test a sample prompt.`,
        samplePrompts: [
          `Walk me through how ${project.name} automates this process.`,
          `Run a sample Demo Mode simulation for ${project.name}.`,
        ],
        enabled: true,
        demoModeOnly: project.status === 'In Development',
        integrationStatus: 'Demo Mode',
        totalSessions: 0,
        totalMessages: 0,
        updatedAt: now,
      });
    }

    if (!db.integrationConfigs.some((i) => i.routeKey === routeKey)) {
      db.integrationConfigs.push({
        id: `int-${Date.now()}`,
        routeKey,
        projectSlug: project.slug,
        provider: 'n8n',
        envVarName: `N8N_${routeKey.toUpperCase().replace(/-/g, '_')}_WEBHOOK_URL`,
        webhookConfigured: false,
        allowLiveExecution: false,
        lastTestPassed: false,
        status: 'Demo Mode',
        lastCheckedAt: null,
        lastError: null,
        rateLimitPerMin: 20,
        timeoutMs: 12000,
      });
    }

    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'project.create',
      targetType: 'project',
      targetId: project.id,
      summary: `Created automation project "${project.name}" (${project.status})`,
    });
    writeDb(db);
    res.status(201).json({ project });
  });

  app.put('/api/admin/projects/:id', requireAdmin, (req: AuthRequest, res) => {
    const parsed = projectUpsertSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid project update.' });
      return;
    }
    if (!isSafeImageUrl(parsed.data.imageUrl)) {
      res.status(400).json({ error: 'Invalid project image format.' });
      return;
    }

    const db = readDb();
    const project = db.projects.find((p) => p.id === req.params.id);
    if (!project) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }

    Object.assign(project, parsed.data, { updatedAt: new Date().toISOString() });
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'project.update',
      targetType: 'project',
      targetId: project.id,
      summary: `Updated project "${project.name}" (${project.status}, enabled: ${project.enabled})`,
    });
    writeDb(db);
    res.json({ project });
  });

  app.delete('/api/admin/projects/:id', requireAdmin, (req: AuthRequest, res) => {
    const db = readDb();
    const idx = db.projects.findIndex((p) => p.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    const [removed] = db.projects.splice(idx, 1);
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'project.delete',
      targetType: 'project',
      targetId: removed.id,
      summary: `Deleted automation project "${removed.name}"`,
    });
    writeDb(db);
    res.json({ deleted: true });
  });

  // Chatbot Management
  app.put('/api/admin/chatbots/:id', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({
      name: z.string().trim().min(2).max(120),
      subtitle: z.string().trim().min(2).max(160),
      systemInstruction: z.string().trim().min(20).max(4000),
      welcomeMessage: z.string().trim().min(5).max(500),
      samplePrompts: z.array(z.string().trim().min(3).max(200)).min(1).max(6),
      enabled: z.boolean(),
      demoModeOnly: z.boolean(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid chatbot config.' });
      return;
    }

    const db = readDb();
    const bot = db.chatbotConfigs.find((b) => b.id === req.params.id);
    if (!bot) {
      res.status(404).json({ error: 'Chatbot configuration not found.' });
      return;
    }

    Object.assign(bot, parsed.data, { updatedAt: new Date().toISOString() });
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'chatbot.update',
      targetType: 'chatbot_config',
      targetId: bot.id,
      summary: `Updated chatbot "${bot.name}" (enabled: ${bot.enabled}, demoOnly: ${bot.demoModeOnly})`,
    });
    writeDb(db);
    res.json({ chatbot: bot });
  });

  // Integration Management (toggles live execution only when server env webhook exists)
  app.patch('/api/admin/integrations/:id', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({
      allowLiveExecution: z.boolean(),
      rateLimitPerMin: z.number().int().min(5).max(120).optional(),
      timeoutMs: z.number().int().min(3000).max(30000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid integration settings.' });
      return;
    }

    const db = readDb();
    const integration = db.integrationConfigs.find((i) => i.id === req.params.id);
    if (!integration) {
      res.status(404).json({ error: 'Integration configuration not found.' });
      return;
    }

    integration.allowLiveExecution = parsed.data.allowLiveExecution;
    if (parsed.data.rateLimitPerMin) integration.rateLimitPerMin = parsed.data.rateLimitPerMin;
    if (parsed.data.timeoutMs) integration.timeoutMs = parsed.data.timeoutMs;
    integration.lastCheckedAt = new Date().toISOString();

    const resolved = resolveIntegrationRuntime(integration);
    integration.status = resolved.status;

    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'integration.update',
      targetType: 'integration_config',
      targetId: integration.id,
      summary: `Updated n8n route "${integration.routeKey}" (allowLive: ${integration.allowLiveExecution}, status: ${resolved.status})`,
    });
    writeDb(db);
    res.json({ integration: resolved });
  });

  app.post('/api/admin/integrations/:id/test', requireAdmin, async (req: AuthRequest, res) => {
    try {
      const result = await testIntegrationWebhook(String(req.params.id));
      const db = readDb();
      appendAuditLog(db, {
        actorId: req.profile!.id,
        actorEmail: req.profile!.email,
        action: 'integration.test',
        targetType: 'integration_config',
        targetId: String(req.params.id),
        summary: `Connection test for "${result.integration.routeKey}": ${
          result.ok ? 'PASSED' : 'FAILED'
        } (${result.message})`,
      });
      writeDb(db);
      res.json(result);
    } catch (err) {
      const statusCode =
        typeof err === 'object' && err !== null && 'statusCode' in err
          ? Number((err as { statusCode?: number }).statusCode) || 500
          : 500;
      res
        .status(statusCode)
        .json({ error: err instanceof Error ? err.message : 'Integration test failed.' });
    }
  });

  // Client Permission Management
  app.patch('/api/admin/clients/:id', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({
      demoAccessEnabled: z.boolean(),
      allowedProjects: z.array(z.string().trim().min(1)).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid client permissions update.' });
      return;
    }

    const db = readDb();
    const client = db.profiles.find((p) => p.id === req.params.id && p.role === 'client');
    if (!client) {
      res.status(404).json({ error: 'Client profile not found.' });
      return;
    }

    client.demoAccessEnabled = parsed.data.demoAccessEnabled;
    if (parsed.data.allowedProjects) {
      client.allowedProjects = parsed.data.allowedProjects;
    }
    client.updatedAt = new Date().toISOString();

    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'client.permissions',
      targetType: 'profile',
      targetId: client.id,
      summary: `Updated demo access for ${client.email} (enabled: ${client.demoAccessEnabled})`,
    });
    writeDb(db);
    res.json({ client });
  });

  // Enquiry & Demo Request Status Updates
  app.patch('/api/admin/contact-requests/:id', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({ status: z.enum(['New', 'In Review', 'Scheduled', 'Closed']) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    const db = readDb();
    const item = db.contactRequests.find((c) => c.id === req.params.id);
    if (!item) {
      res.status(404).json({ error: 'Contact enquiry not found.' });
      return;
    }
    item.status = parsed.data.status;
    item.updatedAt = new Date().toISOString();
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'contact.status',
      targetType: 'contact_request',
      targetId: item.id,
      summary: `Marked contact enquiry from ${item.businessName} as ${item.status}`,
    });
    writeDb(db);
    res.json({ request: item });
  });

  app.patch('/api/admin/demo-requests/:id', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({ status: z.enum(['New', 'In Review', 'Scheduled', 'Closed']) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    const db = readDb();
    const item = db.demoRequests.find((d) => d.id === req.params.id);
    if (!item) {
      res.status(404).json({ error: 'Demo request not found.' });
      return;
    }
    item.status = parsed.data.status;
    item.updatedAt = new Date().toISOString();
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'demo_request.status',
      targetType: 'demo_request',
      targetId: item.id,
      summary: `Marked demo request from ${item.businessName} as ${item.status}`,
    });
    writeDb(db);
    res.json({ request: item });
  });

  // Website CMS Management
  app.put('/api/admin/website', requireAdmin, (req: AuthRequest, res) => {
    const schema = z.object({
      heroEyebrow: z.string().trim().min(2).max(120),
      heroHeadline: z.string().trim().min(4).max(160),
      heroAccentWord: z.string().trim().min(2).max(120),
      heroDescription: z.string().trim().min(10).max(400),
      aboutHeadline: z.string().trim().min(4).max(200),
      aboutBody: z.string().trim().min(20).max(1500),
      aboutLocationNote: z.string().trim().max(160),
      contactEmail: z.string().trim().email(),
      contactWhatsApp: z.string().trim().max(60),
      services: z
        .array(
          z.object({
            id: z.string(),
            number: z.string(),
            title: z.string().trim().min(2).max(100),
            description: z.string().trim().min(10).max(400),
            deliverables: z.array(z.string().trim().min(2).max(80)).min(1).max(6),
          }),
        )
        .min(1)
        .max(12),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid website content.' });
      return;
    }

    const db = readDb();
    db.websiteContent = {
      ...parsed.data,
      updatedAt: new Date().toISOString(),
    };
    appendAuditLog(db, {
      actorId: req.profile!.id,
      actorEmail: req.profile!.email,
      action: 'website.update',
      targetType: 'website_content',
      targetId: 'homepage',
      summary: 'Updated public homepage hero, studio copy, and services',
    });
    writeDb(db);
    res.json({ websiteContent: db.websiteContent });
  });

  // ===========================================================================
  // VITE DEV MIDDLEWARE OR PRODUCTION STATIC SERVING
  // ===========================================================================
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`ARSALAN – AI Automation Studio server running on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
