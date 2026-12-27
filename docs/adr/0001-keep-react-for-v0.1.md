# ADR 0001: Keep React for v0.1 and record the deviations from the proposal

- **Status:** accepted for v0.1, awaiting the supervisor's confirmation
- **Date:** 2026-12-27
- **Applies to:** v0.1. Later versions are marked where they matter.

## Context

The project concept (`ThreatLens_Project_Concept.pdf`) recommends Flutter + Dart for one
"Windows/Android interface". It also lists a graph database, three scanners, an ESP32
demonstration and optional LLM explanations.

The README defines v0.1 more narrowly: one event path from a Windows endpoint, through detection
and risk scoring, to a web dashboard. In that scope:

- The Windows part is a collector without a user interface.
- There is no Android client, so Flutter's shared code has nothing to share yet.
- A React and TypeScript site with routing and design tokens already existed.

## Options

| Option | For | Against |
|---|---|---|
| **Keep React 19** | Existing work continues. Real DOM text, which suits the public pages and accessibility tools. Client types are generated from the backend's OpenAPI document | Differs from the proposal. No code shared with a mobile app |
| Rewrite in Flutter now | Matches the proposal | Rewrites the working site for a benefit that v0.1 cannot use. Flutter's documentation says its web output is [not suited to text-rich static pages](https://docs.flutter.dev/platform-integration/web/faq) and that [web accessibility is off by default](https://docs.flutter.dev/ui/accessibility/web-accessibility) |
| React site and a Flutter dashboard | Each tool where it fits | Two frontends and two toolchains for one small product |

## Decision

1. **React 19** serves the web dashboard and the `/downloads` distribution site.
2. **Python 3.14** is the language of the v0.1 Windows endpoint agent.
3. **Kotlin + Jetpack Compose** replaces Flutter + Dart for the future Android client (v0.2 or later).
   Android's security data comes from native APIs, some of them only for
   [device-owner apps](https://developer.android.com/reference/android/app/admin/SecurityLog), and with the
   web dashboard in React there is no second Flutter target to share code with.
4. All business logic stays behind the versioned REST API. A new client needs no change to it,
   except its own sign-in method, because the current session is a browser cookie.

## Deviations from the proposal

| Topic | Proposal | v0.1 | Reason | Later |
|---|---|---|---|---|
| Web dashboard | Flutter + Dart | **React 19** + TypeScript | See above | Stays |
| Download and distribution site | Not specified | **React 19**, `/downloads` in the same app | One frontend to build and secure | Stays |
| Windows application | Flutter interface | **Python 3.14** endpoint agent, command line only | It collects and sends events. The dashboard is the interface. Its simulator also runs on Linux for tests | Windows service |
| Android client | Flutter + Dart | Not built | v0.1 covers one event path | v0.2 or later in **Kotlin + Jetpack Compose** |
| Graph database | Neo4j Community | Deferred. `alert_relationships` in PostgreSQL | v0.1 stores direct links only. In our tests PostgreSQL answered 4-hop queries on 50,000 edges in 4.2 ms | When paths pass about 5 hops, queries pass 500 ms at p95, or edges pass about 1 million |
| Scanners | OWASP ZAP, Prowler, Trivy | Deferred as product features | Scanning needs its own authorization, scheduling and isolation. ZAP may still test ThreatLens itself | v0.2 or later, one at a time |
| ESP32 / IoT | Demonstration device | Deferred | Not part of the event path | An authenticated batch of one event already fits the API |
| LLM explanations | Optional, local or API | Deferred. Explanations are fixed templates over stored evidence | Repeatable, free, and no event data leaves the system | Opt-in |

Items that are deferred have no stub code and no empty tables. The site labels scans and attack paths
as planned.

## Consequences

- The project report must present this table, because marks may depend on the proposal.
- Shared UI code between web and Android is given up. The generated API contract is what they share.
- The team maintains TypeScript and Python now, and Kotlin when the Android client starts.
- If the examiner requires Flutter, or an Android client enters v0.1, this decision must be reopened.
