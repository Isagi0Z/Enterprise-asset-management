# Dependencies Registry

All third-party dependencies are pinned to exact versions, audited for license compatibility, and verified to be released at least 14 days prior to addition (`<= 2026-12-03` at project bootstrap on `2026-12-17`).

## Infrastructure
| Name | Pinned Version | Purpose | License | Release Date |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` (Docker image) | `18.7-alpine` | Primary relational store with PostgreSQL 18 temporal constraints (`WITHOUT OVERLAPS`, `PERIOD` FKs) and `FORCE ROW LEVEL SECURITY` | PostgreSQL License | `2026-11-12` |

## Runtime Dependencies (Phases 1–2)
| Name | Pinned Version | Purpose | License | Release Date |
| :--- | :--- | :--- | :--- | :--- |
| `@simplewebauthn/server` | `14.1.0` | Server-side FIDO2/WebAuthn passkey registration & assertion verification (Steps 2 & 6) | MIT | `2026-11-06` |
| `fastify` | `5.12.8` | HTTP API framework for Steps 1–6 endpoints | MIT | `2026-11-02` |
| `pg` | `8.23.1` | PostgreSQL client with parameterized queries and explicit transaction control | MIT | `2026-09-30` |
| `zod` | `4.6.7` | Deterministic schema validation at API/adapter boundaries | MIT | `2026-10-12` |

## Development & Verification Dependencies (Phase 1)
| Name | Pinned Version | Purpose | License | Release Date |
| :--- | :--- | :--- | :--- | :--- |
| `@eslint/js` | `10.0.1` | ESLint core JS ruleset | MIT | `2026-02-06` |
| `@types/node` | `24.9.2` | TypeScript definitions for Node 24 LTS | MIT | `2025-10-28` |
| `@types/pg` | `8.23.1` | TypeScript definitions for `pg` | MIT | `2026-08-17` |
| `eslint` | `10.16.0` | Static linter | MIT | `2026-11-27` |
| `tsx` | `4.23.15` | TypeScript CLI runner for migrations and `audit-verify` CLI | MIT | `2026-09-20` |
| `typescript` | `6.0.3` | TypeScript compiler and typechecker | Apache-2.0 | `2026-04-16` |
| `typescript-eslint` | `8.74.0` | TypeScript ESLint parser and rules | MIT | `2026-11-23` |
| `vitest` | `5.1.2` | Unit, integration, and security test runner | MIT | `2026-11-25` |
