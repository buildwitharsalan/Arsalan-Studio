# ARSALAN — AI AUTOMATION STUDIO

Monochrome AI Automation Agency portfolio, interactive live demo platform, client dashboard, and administrator studio visually aligned with the RELEX Agency identity (`https://buildwitharsalan.github.io/relex-agency-website/`).

## Core Architecture

- **Frontend**: React + TypeScript + Tailwind CSS (strict black-and-white palette: `#F7F7F5`, `#FFFFFF`, `#111111`, `#6E6E6A`, `#0B0B0B`).
- **Backend**: Express + TypeScript (`server.ts`) with server-side Gemini API (`@google/genai`), server-side n8n webhook proxies, input validation (`zod`), rate limiting, honeypot spam protection, and HMAC + `scrypt` authentication with role-based access control.
- **5 Isolated Project Assistants** (each with its own route, prompt instructions, session log, and webhook env var):
  1. `POST /api/chat/content` — Content Hunter Pro (`N8N_CONTENT_WEBHOOK_URL`)
  2. `POST /api/chat/leads` — AI Lead Generation System (`N8N_LEADS_WEBHOOK_URL`)
  3. `POST /api/chat/gmail` — Gmail Automatic Reply (`N8N_GMAIL_WEBHOOK_URL`)
  4. `POST /api/chat/linkedin` — LinkedIn Content Automation (`N8N_LINKEDIN_WEBHOOK_URL`)
  5. `POST /api/chat/receptionist` — AI Receptionist (`N8N_RECEPTIONIST_WEBHOOK_URL`, explicitly marked **In Development**)
- **Separate General Website Endpoints**:
  - `POST /api/chat/concierge` — Website AI Concierge (`N8N_CHAT_URL`, strictly separate from the 5 project workflows)
  - `POST /api/enquiry` (and `/api/contact`) — Project Enquiry submission (`N8N_ENQUIRY_WEBHOOK_URL`), reporting honest n8n delivery status (`Delivered`, `Not Configured`, or `Failed`).

## Environment Setup

Copy `.env.example` to `.env` (never commit `.env` to Git):

```env
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_ANON_KEY=
SUPABASE_SERVICE_ROLE_KEY=

# Required in production; same value on every app instance
SESSION_SECRET=
APP_URL=https://your-deployed-app.example

GEMINI_API_KEY=

ADMIN_EMAIL=
ADMIN_PASSWORD=

N8N_CHAT_URL=
N8N_ENQUIRY_WEBHOOK_URL=
N8N_CONTENT_WEBHOOK_URL=
N8N_LEADS_WEBHOOK_URL=
N8N_GMAIL_WEBHOOK_URL=
N8N_LINKEDIN_WEBHOOK_URL=
N8N_RECEPTIONIST_WEBHOOK_URL=
```

### Connecting Existing Production n8n Endpoints

Set these strictly on the server (never in client code):
- `N8N_CHAT_URL`: RELEX Website AI Concierge webhook URL (`/webhook/.../chat`)
- `N8N_ENQUIRY_WEBHOOK_URL`: RELEX Project Enquiry webhook URL (`/webhook/relex-project-enquiry`)

After setting any n8n environment variable, open `/admin` → **n8n & Health**, click **Test Connection** to run a real server-side connectivity check, and toggle **Authorize Live Webhook**. An integration only displays `Connected` after passing a real connection test.

## Supabase PostgreSQL & Row Level Security

Run the SQL migrations in order inside the Supabase SQL Editor:
1. `supabase/migrations/001_initial_schema.sql` — creates all 9 normalized tables (`profiles`, `projects`, `chatbot_configs`, `demo_sessions`, `demo_messages`, `contact_requests`, `demo_requests`, `integration_configs`, `audit_logs`) with foreign keys and indexes.
2. `supabase/migrations/002_rls_policies.sql` — enables Row Level Security across all 9 tables with `public.is_admin()` verification and strict client ownership policies.

## Google OAuth Setup (Google Cloud Console + Supabase Auth)

ARSALAN Studio implements Google OAuth through **Supabase Auth (`@supabase/ssr`)** with PKCE code exchange at `/auth/callback`, `HttpOnly` session cookies across page refreshes, and automatic post-login redirect to `/client-portal`.

> **Security rule:** Never place Google Client Secret or `SUPABASE_SERVICE_ROLE_KEY` in frontend code or `VITE_*` / `NEXT_PUBLIC_*` variables. Configure Google Client ID & Secret strictly inside your Supabase Dashboard.

### 1. Google Cloud Console Configuration
1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Configure the **OAuth consent screen** (External or Internal) with app name `ARSALAN — AI Automation Studio` and scopes `openid`, `email`, and `profile`.
3. Create an **OAuth 2.0 Client ID** of type **Web application**.
4. Under **Authorized JavaScript origins**, add your Supabase project URL and application origins:
   - `https://<your-project-ref>.supabase.co`
   - `https://ais-dev-sflrkyzqlhaecqybtyrpjm-677671448233.asia-southeast1.run.app`
   - `https://ais-pre-sflrkyzqlhaecqybtyrpjm-677671448233.asia-southeast1.run.app`
   - `http://localhost:3000` (for local development)
5. Under **Authorized redirect URIs**, add your **Supabase Auth callback URI** (required by Supabase to finish the Google handshake):
   - `https://<your-project-ref>.supabase.co/auth/v1/callback`
6. Copy the generated **Client ID** and **Client Secret**.

### 2. Supabase Dashboard Configuration
1. Open your Supabase project → **Authentication → Providers → Google**.
2. Toggle **Enable Sign in with Google** to **ON**.
3. Paste your Google **Client ID** and **Client Secret** and click **Save**.
4. Open **Authentication → URL Configuration**:
   - Set **Site URL** to your primary app URL (for example `https://ais-pre-sflrkyzqlhaecqybtyrpjm-677671448233.asia-southeast1.run.app` or your custom production domain).
   - Add **all** of the following under **Redirect URLs**:
     - `https://ais-dev-sflrkyzqlhaecqybtyrpjm-677671448233.asia-southeast1.run.app/auth/callback`
     - `https://ais-pre-sflrkyzqlhaecqybtyrpjm-677671448233.asia-southeast1.run.app/auth/callback`
     - `http://localhost:3000/auth/callback`
5. Ensure your server environment defines:
   - `APP_URL` (auto-injected in AI Studio / set to your deployed URL in production)
   - `NEXT_PUBLIC_SUPABASE_URL` (or `SUPABASE_URL`)
   - `NEXT_PUBLIC_SUPABASE_ANON_KEY` (or `SUPABASE_ANON_KEY`)
   - `SUPABASE_SERVICE_ROLE_KEY` (server-only)
   - `SESSION_SECRET` (required in production; generate with `openssl rand -hex 32`, keep it stable and identical across all Cloud Run instances)

### 3. Auth Flow Summary
- Clicking **Continue with Google (Supabase OAuth)** calls `GET /api/auth/google/url`, which invokes `supabase.auth.signInWithOAuth({ provider: 'google', options: { redirectTo: '<APP_URL>/auth/callback', queryParams: { prompt: 'select_account' } } })`, sets PKCE + single-use flow cookies, and redirects/opens Google's official account picker.
- `GET /auth/callback` verifies the single-use flow cookie, calls `supabase.auth.exchangeCodeForSession(code)` via `@supabase/ssr`, persists `HttpOnly` session cookies, syncs the client profile, and redirects to `/client-portal` (or `/admin` if the email matches `ADMIN_EMAIL`).
- Refreshing `/client-portal` restores the session automatically via `GET /api/auth/me` using the `HttpOnly` cookies.
- Clicking **Sign Out** calls `POST /api/auth/logout`, revoking the Supabase session and clearing all auth cookies.

### Production OAuth signing secret

Set `SESSION_SECRET` in the deployment environment (for example, generate one with `openssl rand -hex 32`). Keep the same value across all instances and deployments. Cloud Run instances do not share local `.data` files, so the local-development fallback cannot be used for OAuth cookie signing in production.

## Scripts & Local Development

```bash
npm install
npm run dev          # Starts Express + Vite middleware on port 3000
npm run lint         # TypeScript type-check (tsc --noEmit)
npm run build        # Production Vite bundle
npx tsx --test src/utils/validation.test.ts src/server/supabaseAuth.test.ts  # Unit tests
```

## Security Guarantees

- All AI API keys, Supabase service keys, Google OAuth secrets, admin credentials, and n8n webhook URLs remain strictly server-side.
- OAuth initiation uses PKCE via `@supabase/ssr`, single-use browser-bound flow cookies to prevent Login CSRF, `HttpOnly` session cookies, and `Origin` header validation on cookie-authenticated mutations.
- Outbound n8n webhook URLs are validated to require HTTPS and block localhost, loopback, metadata, and private IP ranges.
- Public registration and Google OAuth always assign `role = 'client'` unless the verified email matches the server-configured `ADMIN_EMAIL`.
- Every assistant enforces bilingual English/Hinglish responses, honest Demo Mode disclosure, and prompt/secret confidentiality.
