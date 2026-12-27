# Frontend Stack, SPA Session Security and API Contract Sharing (ThreatLens v0.1)

Checked 2026-12-26. Evidence labels: **[TESTED]** = run by this researcher in a scratch copy of `frontend/` (Node 24.24.0, npm 11.21.3, TypeScript 6.0.3, Vite 8.4.6, system Chrome 159; FastAPI 0.168.5, Pydantic 2.14.4, PyJWT 2.15.1). **[REGISTRY]** = `npm view`. **[READ]** = documentation. The repo was not modified except for this file. Tested findings have no URL because they are local experiments; the setup is described with each one.

Decision summary:

| Topic | Decision for v0.1 |
|---|---|
| Framework | Keep React; defer Flutter to a v0.2+ Android client |
| Upgrade first | `npm update` (the committed lockfile has 1 critical + 2 high audit entries; the update gives 0) |
| Stay pinned | TypeScript `~6.0`, `react-router-dom` 7.18.x (do not take TS 7 or Router 8 now) |
| Add at runtime | `@tanstack/react-query`; `recharts` (lazy-loaded, only if a real time-series chart is built) |
| Contract | FastAPI -> committed `shared/openapi.json` -> **orval 8.56.0** (exact pin). Not openapi-typescript: it is in maintenance mode and does not accept TS 6 |
| Mocks/tests | MSW 3, Vitest 5, Testing Library, Playwright |
| Skip | TanStack Table, react-hook-form, zod, SWR, @xyflow/react, Cytoscape, ECharts |
| Routing | Declarative mode + `RequireAuth` layout route |
| Live data | Polling (alerts about 10 s) |
| Session | JWT inside a `__Host-Http-` HttpOnly SameSite=Strict cookie, checked against a server-side session row |

## React or Flutter for v0.1?

### Takeaway
Keep React. A finished landing page, tokens and routing already exist, and v0.1 has no Android client, so Flutter's main benefit (one codebase for Windows and Android) is not used yet. Present it in the report as a documented, scoped deviation, not as a claim that Flutter is bad.

### Cited Findings
- The PDF recommends "Flutter + Dart" for a "Windows/Android interface" (sections 6 and 10) and puts the "Flutter dashboard" in roadmap phase 11. The repo README defines v0.1 as ending in a "web-dashboard". Local sources: `/home/aksh/Projects/Threatlens/ThreatLens_Project_Concept.pdf`, `/home/aksh/Projects/Threatlens/README.md`.
- [READ] Flutter web suits app-centric experiences (PWAs, SPAs, existing Flutter mobile apps), but is "not suitable for static websites with text-rich flow-based content". Its docs recommend plain HTML or Jaspr for landing and marketing content — [Flutter web FAQ](https://docs.flutter.dev/platform-integration/web/faq). An authenticated dashboard is therefore a legitimate Flutter use case; the landing page is not.
- [READ] "For performance reasons, Flutter's web accessibility is not on by default"; the user must press an invisible "Enable accessibility" button, or the developer must call `SemanticsBinding.instance.ensureSemantics()` — [Flutter web accessibility](https://docs.flutter.dev/ui/accessibility/web-accessibility).
- [READ] Flutter web draws through the CanvasKit and Skwasm renderers using WebGL/WebGPU — [Flutter renderers](https://docs.flutter.dev/platform-integration/web/renderers).
- [READ] With `--wasm`, Chromium 137+ runs Wasm by default; Firefox and Safari fall back to dart2js + CanvasKit by default. Multi-threaded rendering needs COOP/COEP headers — [Flutter Wasm](https://docs.flutter.dev/platform-integration/web/wasm).
- Current stable Flutter is 3.50.4 (2026-12-21, Dart 3.14.4) — [Flutter release index](https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json).
- [TESTED] The current React app builds to 310 kB JS (94 kB gzip) + 50 kB CSS (9 kB gzip) in about 0.3 s.

### Inferences
- What Flutter buys: shared UI code for Windows desktop + Android + web, and literal agreement with the PDF. What it costs now: rewriting about 4,300 lines of components/CSS, a second language for three parallel agents, canvas output that is harder to inspect and test through the DOM, and opt-in accessibility.
- The Windows *agent* is a Python collector, so it does not need Flutter either.
- Suggested report wording: "The concept document recommended Flutter to share one interface between Windows and Android. v0.1 delivers one web dashboard and a headless Windows agent, so that benefit does not yet apply. A React/TypeScript client was already in place, uses native DOM semantics, and consumes types generated from the backend contract. All business logic stays behind a versioned REST/OpenAPI interface, so a Flutter client can be added without backend changes." Record it as an ADR (context, options, decision, consequences) and list it in a "deviations from proposal" table.
- v0.2+ role for Flutter: an Android companion app (alert list, acknowledge, device status) generated from the same `openapi.json`, using short-lived bearer tokens in platform secure storage. Do not rebuild the web dashboard.

### Gaps
- No current official figure was found for Flutter web's minimum download size; do not quote one. No Flutter build was tested.

## Which libraries work with React 19, TypeScript 6 and Vite 8, and which are needed?

### Takeaway
Nearly everything is compatible; the exception is `openapi-typescript` (peer `typescript ^5.x`). v0.1 needs one new runtime library, TanStack Query, plus one lazy chart library if a real chart is built.

### Cited Findings
**First action: update the lockfile.** [TESTED] `npm ci` on the committed lockfile reports 3 vulnerable packages. `npm update` within the existing ranges fixes all of them, and `tsc -b` + `vite build` still pass.
- Vite 8.3.1 is locked. Critical: "Network-exposed development server permits remote code execution", affects >=8.3.0 <8.3.7 — [GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7). Use 8.4.6 and do not run the dev server with `--host`.
- react-router 7.18.4 is locked. Two high advisories, affects <7.18.5 — [GHSA-2rq8-3rm6-2w8f](https://github.com/advisories/GHSA-2rq8-3rm6-2w8f), [GHSA-qhgm-jj2j-75wj](https://github.com/advisories/GHSA-qhgm-jj2j-75wj). The first title concerns SSR, which this app does not use; upgrade anyway.

**Installed baseline after update** [TESTED]: react/react-dom 19.3.1, react-router-dom 7.18.8, typescript 6.0.3, vite 8.4.6, @vitejs/plugin-react 6.4.0, oxlint 1.99.0.

**Candidates.** Versions, peers and licences are [REGISTRY]. "Added gzip" is [TESTED]: a minimal import built with Vite 8.4.6, minus a React-only baseline of 67.3 kB gzip. Treat sizes as approximate; real use adds more.

| Package | Version | React/TS peer range | Licence | Added gzip | v0.1 |
|---|---|---|---|---|---|
| [@tanstack/react-query](https://www.npmjs.com/package/@tanstack/react-query) | 5.108.10 | react ^18 \|\| ^19 | MIT | ~10 kB | **Yes** |
| [swr](https://www.npmjs.com/package/swr) | 2.5.1 | react ^16.11–^19 | MIT | ~5 kB | No (Query covers it) |
| [@tanstack/react-table](https://www.npmjs.com/package/@tanstack/react-table) | 9.3.8 | react >=18 | MIT | ~10 kB | Skip |
| [recharts](https://www.npmjs.com/package/recharts) | 3.11.3 | react, react-dom, react-is ^16.8–^19 | MIT | ~110 kB | Optional, lazy |
| [chart.js](https://www.npmjs.com/package/chart.js) + [react-chartjs-2](https://www.npmjs.com/package/react-chartjs-2) | 4.6.4 / 6.0.2 | react ^16.8–^19 | MIT | ~56 kB | Alternative |
| [@visx/xychart](https://www.npmjs.com/package/@visx/xychart) | 4.0.0 | react ^18 \|\| ^19; @react-spring/web | MIT | ~36 kB | No |
| [uplot](https://www.npmjs.com/package/uplot) | 1.6.32 (Mar 2025) | none (imperative) | MIT | ~22 kB | No |
| [echarts](https://www.npmjs.com/package/echarts) (tree-shaken) | 6.1.0 | none | Apache-2.0 | ~170 kB | No |
| [@xyflow/react](https://www.npmjs.com/package/@xyflow/react) | 13.1.0 | react >=18 | MIT | ~83 kB | Defer to v0.2 |
| [cytoscape](https://www.npmjs.com/package/cytoscape) | 3.35.1 | none | MIT | ~137 kB | Defer; for large graphs |
| [react-hook-form](https://www.npmjs.com/package/react-hook-form) | 7.94.0 | react ^16.8–^19 | MIT | ~13 kB | Skip |
| [zod](https://www.npmjs.com/package/zod) | 4.6.7 | none | MIT | ~22 kB | Skip |

- [TESTED] Query, Table, Recharts, react-is, xyflow, react-hook-form, zod and @hookform/resolvers 7.0.29 installed together without peer errors on React 19.3.1 / TS 6.0.3 / Vite 8.4.6.
- [READ] **TanStack Table 9 is a breaking rewrite of the API most tutorials (and AI models) know**: `useReactTable` -> `useTable`, a required `features` option, `getState()` -> `table.state`, ESM-only — [v9 migration guide](https://tanstack.com/table/latest/docs/framework/react/guide/migrating). Agents will likely write v8 code by default.

### Inferences
- Table: server-side filter + cursor pagination with a plain semantic `<table>` is enough for v0.1.
- Charts: the existing `DashboardPreview` already draws risk bars in CSS. Use CSS bars for severity counts; add Recharts behind `React.lazy` only for an "events/anomaly score over time" chart. Pass the `--tl-*` tokens as colours.
- Forms: Login has two fields. Use native `<form>` validation and show server 422/401 errors. The backend is the authority.
- Severity must not rely on colour alone: `--tl-low` equals `--tl-accent` (#38bdf8), so always show a text label.
- For the v0.2 attack-path view, prefer @xyflow/react (nodes are React/HTML components, so tokens apply); Cytoscape.js suits larger graphs and graph algorithms.

### Gaps
- Libraries marked "skip" were bundled, not used in real screens.

## TypeScript 6 and Vite 8 problems

### Takeaway
Stay on TypeScript 6.0.x. TS 7 is already npm `latest`, so an unpinned `npm i typescript` installs a version that breaks tools using the compiler API. Vite 8 caused no problem in any test.

### Cited Findings
- [REGISTRY] `typescript` latest is 7.1.2; newest 6.x installed was 6.0.3 — [typescript](https://www.npmjs.com/package/typescript). The repo's `~6.0.2` range correctly prevents the jump.
- [READ] TS 7.0 "does not ship with an API"; Microsoft expected a new, different API in 7.1 and suggests running 6.0 beside 7.0 through npm aliases (`@typescript/typescript6`) — [TypeScript 7.0 announcement](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/).
- [READ] TS 6 changed defaults: `strict: true`, `types: []`, `module: esnext`, `rootDir: .`; `baseUrl`, `moduleResolution: node` and `target: es5` are deprecated and removed in 7 — [TypeScript 6.0 notes](https://www.typescriptlang.org/docs/handbook/release-notes/typescript-6-0.html).
- [TESTED] `tsconfig.app.json` has no `strict` key; strict checks are active only because of the TS 6 default. Add `"strict": true` explicitly so a downgrade cannot silently disable it.
- [TESTED] The existing app type-checks under both 6.0.3 and 7.1.2.
- [READ] Vite 8 uses Rolldown and Oxc instead of esbuild, raises the default browser target (e.g. Chrome 111, Safari 16.4) and changes default imports from CommonJS packages; `legacy.inconsistentCjsInterop: true` is a deprecated temporary workaround — [Vite 8 migration](https://vite.dev/guide/migration).
- [TESTED] openapi-typescript 7.13.0 by TypeScript version:

| TypeScript | Result |
|---|---|
| 5.9 | Works |
| 6.0.3, plain install | `ERESOLVE`, install refused |
| 6.0.3, npm `overrides` | Works; output byte-identical to TS 5.9 |
| 7.1.2, npm `overrides` | Crashes (`Cannot read properties of undefined (reading 'createKeywordTypeNode')`) |

### Inferences
- No library listed above needs a Vite workaround. Use `paths`, never `baseUrl`, for import aliases.

### Gaps
- Known issues were not surveyed exhaustively; the evidence is these builds plus the official guides.

## React Router mode and protected routes

### Takeaway
Stay in declarative mode with the current `<BrowserRouter>`. TanStack Query supplies loading state and caching, which is the case the docs describe for declarative mode.

### Cited Findings
- [READ] Declarative mode is for apps that "have a data layer that either skips pending states... or has its own abstractions for them"; data mode adds loaders, actions and pending states through `createBrowserRouter` — [React Router modes](https://reactrouter.com/start/modes).
- [READ] React Router 8 removes the `react-router-dom` package and needs Node 22.22+ and React 19.2.7+ — [v7 upgrade guide](https://reactrouter.com/upgrading/v7). [REGISTRY] v8 is 8.5.5; the v7 line is 7.18.8 — [react-router](https://www.npmjs.com/package/react-router).
- [TESTED] On this app, v8 needed only an import rename from `react-router-dom` to `react-router`; type-check and build passed. It is a cheap later upgrade, not a v0.1 need.
- [TESTED in Chrome] A `RequireAuth` layout route showed `/dashboard` to a mocked logged-in user and redirected to `/login` when the mocked `/auth/me` returned 401.

### Inferences
- `App.tsx` currently wraps every route in the marketing `Navbar` and `Footer`. Split it into two layout routes: `MarketingLayout` (home, downloads, login) and `RequireAuth` -> `AppShell` (sidebar + `<Outlet/>`) for `/dashboard/*`.
- Guard logic: call `GET /api/v1/auth/me`; pending -> "Checking session"; 401 -> `<Navigate to="/login" replace state={{from}}>`; other errors -> "Backend unavailable" (do not log the user out because the server is down). Validate `from` as an in-app path. Do not retry 401.
- The guard is only UX. Every API endpoint must enforce authentication and RBAC itself.
- `React.lazy` the dashboard routes so the landing page does not load dashboard code.

### Gaps
- No published end-of-support date was found for React Router 7.

## Live updates: polling, SSE or WebSocket?

### Takeaway
Use polling in v0.1. It needs no extra infrastructure and is enough for demo-scale alerts. SSE is the natural v0.2 upgrade; WebSocket is unnecessary because the browser never needs to stream data up.

### Cited Findings
- [READ] TanStack Query polls with `refetchInterval`, which can be a function that returns `false` to stop — [polling guide](https://tanstack.com/query/latest/docs/framework/react/guides/polling).
- [READ] FastAPI has native SSE (`from fastapi.sse import EventSourceResponse`), added in 0.135.0, including `Last-Event-ID` resume — [FastAPI SSE](https://fastapi.tiangolo.com/tutorial/server-sent-events/).
- [READ] Without HTTP/2, browsers allow only 6 SSE connections per browser + domain — [MDN SSE](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events).
- [READ] Vite does not check the Origin of proxied WebSocket requests; the backend must — [Vite server options](https://vite.dev/config/server-options).
- [TESTED in Chrome] SSE through the Vite proxy arrived incrementally (messages at about 20, 510 and 1010 ms), so a later move will work in development.

### Inferences
- Suggested intervals: alerts 10 s, overview 30 s, devices 30 s; invalidate queries straight after a mutation. The detection-latency metric in the PDF should be measured in the backend, not include the poll delay.

### Gaps
- No load test was run.

## Browser session security and the PDF's JWT requirement

### Takeaway
Put a signed JWT in a `__Host-Http-` HttpOnly, Secure, SameSite=Strict cookie, and check its session ID against a PostgreSQL row on every request. This satisfies "JWT: authenticated API requests", keeps the token away from JavaScript and gives real logout. No refresh token and no localStorage.

### Cited Findings
- **The IETF document is now an RFC**: RFC 10017 / BCP 212, "OAuth 2.0 for Browser-Based Applications", August 2026 — [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt).
- RFC 10017 section 7.1: for a frontend with its own backend, OAuth "is often not needed. Instead of using access tokens, the application can rely on server-side cookie-based session state" — [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt). ThreatLens matches this case; it is not an OAuth deployment.
- RFC 10017 section 6.1.3.2 cookie rules: Secure MUST; HttpOnly MUST; SameSite=Strict, path `/`, no Domain and a prefix such as `__Host-Http-` SHOULD. They are written for a backend-for-frontend, and section 7.1 refers to them for this case — [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt).
- RFC 10017 section 8.5: localStorage "does not protect against unauthorized access from malicious JavaScript" — [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt).
- OWASP: "Do not store session identifiers in local storage as the data is always accessible by JavaScript" — [HTML5 Security](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html).
- **OWASP prefers opaque sessions**: "For traditional web applications, prefer server-side session management using opaque, cryptographically random session identifiers ... unless there is a specific architectural need for JWTs", because revocation, logout and privilege changes are hard with stateless JWTs — [OWASP JWT](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html).
- OWASP session rules: regenerate the ID after a privilege change; invalidate on the server at logout; idle timeouts of 15-30 minutes are common for low-risk apps — [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
- OWASP CSRF: `Sec-Fetch-Site` is "the primary signal for CSRF protection"; SameSite "does not replace a proper CSRF defense in most deployments"; custom headers suit API endpoints — [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). RFC 10017 also accepts a required static custom header, e.g. `My-Static-Header: 1` — [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt).
- FastAPI's tutorial teaches JWT as a bearer token with PyJWT and pwdlib — [FastAPI JWT](https://fastapi.tiangolo.com/tutorial/security/oauth2-jwt/). Copying it directly leaves the SPA to decide where to store the token.
- MDN: Secure's `https:` requirement is ignored on localhost — [MDN Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).
- Browser support: `__Host-` in Chrome 49+, Firefox 50+, Safari 13+; `__Host-Http-` in Chrome 140+, Firefox 143+, not Safari; `Sec-Fetch-Site` in Chrome 76+, Firefox 90+, Safari 16.4+ — [MDN browser-compat-data 8.1.14](https://github.com/mdn/browser-compat-data).

**Browser tests** [TESTED, Chrome 159, FastAPI behind the Vite proxy]. The test cookies held opaque random tokens looked up on the server; the JWT layer was not built.

| Check | Result |
|---|---|
| Secure `__Host-` and `__Host-Http-` cookies over `http://localhost` | Both stored |
| Same over `http://127.0.0.1` | Both stored |
| Same over plain HTTP on another hostname | **Silently rejected** |
| `document.cookie` | Empty (HttpOnly works) |
| POST without the custom header | 403 |
| Attack page on `127.0.0.1:8299` (cross-site) | Cookie not sent; session survived |
| Attack page on `localhost:8299` (same-site, other port) | **Cookie was sent despite SameSite=Strict**; blocked only by the server's header/Origin/Sec-Fetch-Site check |
| Logout, then replay of the old cookie | 401 |
| Host header seen by FastAPI behind the proxy | `127.0.0.1:8199`, not the browser's origin |

### Inferences
**Recommended design**

Cookie:
```
Set-Cookie: __Host-Http-tl_session=<JWT>; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Strict
```
No `Domain`. The name also begins with `__Host-`, so browsers without `__Host-Http-` support should still apply the `__Host-` rules.

JWT: HS256 with one pinned algorithm; claims `iss=threatlens`, `aud=threatlens-web`, `sub`, `sid`, `iat`, `exp` (8 h). No personal data. Read the role from the database, not the token, so role changes apply at once.

Table: `sessions(id, user_id, created_at, expires_at, revoked_at)`.

1. `POST /api/v1/auth/login` `{email, password}` with `X-ThreatLens-CSRF: 1`. Rate-limit it; return the same error for unknown user and wrong password. On success create a **new** session row, set the cookie, return the user (never the token).
2. The SPA calls `GET /api/v1/auth/me` on load to learn the user and role.
3. Each request: verify signature, `alg`, `iss`, `aud`, `exp`; load the session by `sid`; reject if revoked, expired or the user is disabled; then check RBAC.
4. CSRF middleware for POST/PUT/PATCH/DELETE, **including login**: require `X-ThreatLens-CSRF: 1`; if `Sec-Fetch-Site` is present it must be `same-origin`; `Origin` must be in a configured allowlist. Do not compare `Origin` with `Host`, because the proxy changes `Host`. GET must never change state.
5. `POST /api/v1/auth/logout`: set `revoked_at`, delete the cookie with the same attributes, call `queryClient.clear()`, go to `/login`. Password change or user disable revokes all of that user's sessions.
6. Expiry: 401 -> clear cache -> `/login`. No refresh token.

Same origin: in development `server.proxy: { '/api': 'http://127.0.0.1:8000' }`; in the demo, one reverse proxy serves both `dist/` and `/api`. **Do not add CORS middleware.** The SPA uses relative `/api` URLs only.

Demo warning: opening the dashboard at `http://192.168.x.x` will look like "login succeeds but I am still logged out", because the Secure cookie is dropped. Use `localhost` on the server machine, or HTTPS at the reverse proxy. Do not remove `Secure`.

Agents are separate: they send `Authorization: Bearer` with a different audience/credential. Browser routes must ignore bearer headers and agent routes must ignore cookies, so agent routes need no CSRF check.

Honest statement for the report: the server-side lookup means the JWT is not stateless, and an opaque ID would be equally secure and simpler. JWT is used because the specification requires it; `sid` adds the revocation JWT lacks. HttpOnly stops token *theft*, but XSS could still send requests from the victim's page, so avoid `dangerouslySetInnerHTML` (event data is attacker-controlled) and add a CSP.

- Idle timeout: background polling would keep an idle session alive for ever. Use the 8 h absolute limit in v0.1 and record idle timeout as a known limitation.
- `index.html` loads Google Fonts; self-host them for a stricter CSP and an offline demo.

### Gaps
- Only Chrome was tested. Whether Safari accepts Secure cookies on `http://localhost` was not confirmed; demo in Chrome, Edge or Firefox.

## Contract sharing: FastAPI OpenAPI 3.1 to TypeScript

### Takeaway
Use orval 8.56.0, pinned exactly. It is the only one of the three that is actively released, has no TypeScript peer conflict, passed a clean audit, and generates both React Query hooks and MSW mocks. openapi-typescript is officially in maintenance mode.

### Cited Findings

| | openapi-typescript + openapi-fetch / openapi-react-query | @hey-api/openapi-ts | orval |
|---|---|---|---|
| Version | 7.13.0 / 0.17.0 / 0.5.4 | 0.99.0 | 8.56.0 |
| Last stable release | 2026-02-11 | 2026-06-22 | 2026-12-26 |
| Status | **"in maintenance mode and is no longer receiving future updates"** ([README](https://github.com/openapi-ts/openapi-typescript)) | "in initial development. Please pin an exact version" ([docs](https://heyapi.dev/openapi-ts/get-started)) | Active; three releases 17-26 Dec |
| TypeScript peer | `^5.x` | `>=5.5.3 \|\| >=6.0.0 \|\| 6.0.1-rc` | none |
| Output | One `.d.ts`; tiny runtime (~2 kB gzip) | Types + SDK + bundled client | Models, hooks, MSW handlers, faker data |
| `npm audit` [TESTED] | Clean | **1 critical, 2 high, 1 moderate in dependencies** (cross-spawn, js-yaml, semver) | Clean |
| Weekly downloads | 19.6 M | 6.8 M | 4.7 M |
| Licence | MIT | MIT | MIT |

Sources: [openapi-typescript](https://www.npmjs.com/package/openapi-typescript), [openapi-fetch](https://www.npmjs.com/package/openapi-fetch), [openapi-react-query](https://www.npmjs.com/package/openapi-react-query), [@hey-api/openapi-ts](https://www.npmjs.com/package/@hey-api/openapi-ts), [orval](https://www.npmjs.com/package/orval), [npm downloads API](https://api.npmjs.org/downloads/point/last-week/orval).

- TypeScript 6 support has been requested in openapi-typescript since March 2026 and is still open — [issue 2723](https://github.com/openapi-ts/openapi-typescript/issues/2723). A fork, [openapi-typesafe](https://www.npmjs.com/package/openapi-typesafe), exists but is a release candidate (1.0.0-rc.16) with one maintainer; not recommended.
- [TESTED] FastAPI 0.168.5 emits OpenAPI `3.1.0`; exporting twice gave identical bytes with `sort_keys=True`.
- [TESTED] Orval on a sample contract (login, me, list alerts):
  - generated typed hooks; output identical on a second run;
  - type-checked under TS 6.0.3 **and** 7.1.2, so it does not block a later upgrade;
  - passed a Vitest 5 + jsdom + MSW 3 component test;
  - rejected an invalid severity (`'urgent'`) at compile time;
  - drove `/dashboard` in Chrome with **no backend running**.
- [READ] MSW 3.0 (2026-09-28) renamed `onUnhandledRequest` to `onUnhandledFrame` and moved `http`/`HttpResponse` to `msw/http` — [MSW 3 migration](https://mswjs.io/docs/migrations/2.x-to-3.x/). Agents will likely write v2 code.
- [READ] The `msw/vite` plugin serves the worker in development only, so it does not reach the production build — [MSW Vite](https://mswjs.io/docs/integrations/vite/).
- [TESTED] If openapi-fetch is ever used: it captures `globalThis.fetch` when the client is created, so MSW never intercepts it. Fix: `createClient({ fetch: (r) => globalThis.fetch(r) })`.

### Inferences
**Layout**
```
backend/app/schemas/*.py            source of truth (Pydantic)
backend/scripts/export_openapi.py   app.openapi() -> json, indent=2, sort_keys=True, newline
shared/openapi.json                 committed, generated, never hand-edited
frontend/orval.config.ts            input ../shared/openapi.json, client react-query, httpClient fetch, mock true
frontend/src/api/http.ts            hand-written mutator: CSRF header, same-origin, ApiError
frontend/src/api/generated/         committed, generated
frontend/src/mocks/                 hand-written demo fixtures
```

**Commands**
```
(cd backend && python scripts/export_openapi.py > ../shared/openapi.json)
(cd frontend && npm run api:gen)          # "api:gen": "orval"
```

**CI drift check**: run both commands, then fail if `git status --porcelain shared/openapi.json frontend/src/api/generated` prints anything (this also catches new files, which `git diff --exit-code` misses). Then run `tsc -b`, lint, tests and build.

**Parallel start**
1. Day 1: the backend agent commits Pydantic schemas and route signatures whose bodies return 501. `app.openapi()` needs no database or logic. Export the JSON.
2. The frontend agent generates hooks and mocks and builds screens with `VITE_API_MOCK=1 npm run dev`.
3. As endpoints become real, turn off their mocks. Screen code does not change.
4. Contract changes go through one owner in a small separate commit: schema + `openapi.json` + generated code.

**Backend rules that improve the generated code**
- Set `generate_unique_id_function=lambda route: route.name` and keep route names unique, giving `useListAlerts` instead of long names.
- Declare a `response_model` everywhere and use `StrEnum`/`Literal` for severities and states.
- Avoid defaults on response-model fields: in the test, `status = "open"` became optional (`status?:`) in the orval output.
- Fix cursor pagination (`{items, next_cursor}`) and one error shape on day 1.

- Generated mock data is random (titles are random letters). Write fixed fixtures for demos and tests by passing overrides to the generated handlers.
- Pin orval exactly; it releases every few days.
- Keep `shared/` to the contract, not shared runtime code.

### Gaps
- `msw/vite` was read, not tested; the browser test used `msw init public`, which copied the worker into the production build. Use the plugin to avoid that.
- Orval was tested with three endpoints only; no file upload or union-heavy schemas.

## Which of the 11 screens belong in v0.1?

### Takeaway
Build five screens: Login, Overview, Devices, Alerts (with detail) and Incidents (with detail). These cover the whole v0.1 pipeline; the rest depend on features that do not exist yet.

### Cited Findings
- The 11 screens are listed in PDF section 10. Section 9 defines the incident states: New, Investigating, Contained, Resolved, False Positive. Section 11 puts scan orchestration in phase 7 and graph analysis in phase 10. Local source: `/home/aksh/Projects/Threatlens/ThreatLens_Project_Concept.pdf`.

### Inferences

| Screen | v0.1 | Reason |
|---|---|---|
| Login | Yes | Required for authentication and RBAC |
| Overview | Yes | Severity counts, devices online, recent alerts |
| Devices | Yes | Proves the agent is connected: last seen, event count, risk |
| Alerts + detail | Yes, **most important** | Show evidence events, rule hit, anomaly score and risk breakdown together |
| Incidents + detail | Yes | State changes, notes, linked alerts, audit trail |
| Risk | Merge | Breakdown in alert detail; summary in Overview |
| Findings | Merge | No scanners in v0.1, so findings would duplicate alerts |
| Scans | Defer | No scan jobs |
| Relationships | Defer | Phase 10; needs graph data |
| Reports | Defer | Use browser print of an incident if needed |
| Settings | Defer | Seed users with a script |

- Signup: the repo has a `/signup` page, but it is not one of the PDF's screens. Open registration on a security console is a risk; seed an admin and remove the link.
- Do not show deferred screens as empty menu items. The landing page advertises scans and attack paths; mark them "planned" so the demo makes no false claim.
- Build order: app shell + Login -> Alerts -> Devices -> Incidents -> Overview.

### Gaps
- This is a scope judgement; check it against any marking scheme.

## Frontend test tooling

### Takeaway
Vitest 5 + Testing Library + MSW 3 for components, and a few Playwright tests for the main flow. All are compatible with Vite 8 and React 19.

### Cited Findings

| Package | Version | Relevant peers / engine |
|---|---|---|
| [vitest](https://www.npmjs.com/package/vitest) | 5.1.2 | vite ^6.4 \|\| ^7 \|\| ^8; Node ^22.12 \|\| ^24 \|\| >=26 |
| [jsdom](https://www.npmjs.com/package/jsdom) | 31.3.0 | Node ^22.22.2 \|\| ^24.15 \|\| >=26 |
| [@testing-library/react](https://www.npmjs.com/package/@testing-library/react) | 16.3.3 | react ^18 \|\| ^19; @testing-library/dom ^10 |
| [@testing-library/dom](https://www.npmjs.com/package/@testing-library/dom) | 10.4.2 | install explicitly |
| [@testing-library/user-event](https://www.npmjs.com/package/@testing-library/user-event) | 14.6.15 | dom >=7.21.4 |
| [@testing-library/jest-dom](https://www.npmjs.com/package/@testing-library/jest-dom) | 8.0.0 | vitest >=5 <6 |
| [msw](https://www.npmjs.com/package/msw) | 3.0.13 | typescript >=5.9; vite >=6; Node >=22.12 |
| [@playwright/test](https://www.npmjs.com/package/@playwright/test) | 1.66.1 | Node >=20 |
| [@axe-core/playwright](https://www.npmjs.com/package/@axe-core/playwright) | 4.14.1 (MPL-2.0) | optional accessibility checks |

- [TESTED] All except @axe-core/playwright installed together without peer errors. Vitest + jsdom + Testing Library + MSW passed a component test, and Playwright drove system Chrome via `channel: 'chrome'`, so no browser download was needed.

### Inferences
- Pin the team to Node 24 LTS (>=24.15) with `.nvmrc` and `engines`; it satisfies every range above, plus orval (>=22.19).
- Minimum Playwright set: (1) wrong password shows an error; (2) `/dashboard` while logged out redirects to `/login`; (3) login -> alert -> incident state change; (4) after logout the old cookie gives 401. Test 4 is good security evidence for the report.
- Run (3) and (4) against the real backend, not mocks.

### Gaps
- jest-dom and user-event were installed but not exercised.
