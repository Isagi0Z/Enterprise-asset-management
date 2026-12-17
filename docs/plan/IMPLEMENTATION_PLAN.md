# Security-Hardened IT Asset Management Module (Steps 1–6) — Approved Implementation Plan

> [!NOTE]
> **Approved Plan:** Open decisions `D1`–`D8` are confirmed on their recommended defaults and [AGENTS.md](../../AGENTS.md) operates in autonomous phase execution mode across Phases 1–7 (`phase/1-*` through `phase/7-*`).

---

## 1. Workspace Audit & Confirmed Architecture Decisions

### 1.1 Workspace & Toolchain Baseline
- **Repository:** `d:\AssetManagementEnterprise` on branch `main` (bootstrapped greenfield).
- **PostgreSQL Pin:** **PostgreSQL `18.7`** (`postgres:18.7-alpine`), required for native SQL temporal constraints (`WITHOUT OVERLAPS` / `PERIOD` foreign keys).

### 1.2 Confirmed Decisions (`D1`–`D8`)

| # | Decision | Confirmed Selection |
| :--- | :--- | :--- |
| **D1** | **Backend Runtime & Stack** | **Option A:** TypeScript + Fastify (Node `24.24.0` LTS) + `pg` raw parameterized SQL |
| **D2** | **Forward-Only SQL Migration Runner** | **Option A:** Repo-owned checksum-verified transactional SQL runner (`db/migrations/000N_*.sql`) |
| **D3** | **Canonical Step 2 Initial Status** | **Option A:** `REGISTERED` (replaces illegible Box 2 caption; DOA/wrong-spec → `VENDOR_RMA`) |
| **D4** | **COO Financial Field Visibility** | **Option A:** Read-only summary financial fields (`acquisition_cost_total`, `currency`, `book_value`, `depreciation_method`, `is_capitalized`, `approval_amount_band`); vendor bank/tax IDs and detailed TAX-book schedules remain CFO-only; HR/EMPLOYEE 100% masked |
| **D5** | **ADMIN "Full Access" Resolution** | **Option A:** Partition `ADMIN` via ABAC sub-scopes (`admin:procurement`, `admin:registrar`, `admin:finance_ops`, `admin:it_hardening`, `admin:custodian_ops`, `admin:policy_admin`, `admin:audit_reader`) + dynamic per-object SoD + zero audit mutation |
| **D6** | **Audit Signing Key & External Anchoring** | **Option A:** `AuditSignerPort` (Ed25519/HMAC key outside DB) + `TimeAnchorPort` (append-only external WORM log + RFC 3161 TSA mock) |
| **D7** | **MVP Client Surface** | **Option A:** API-first REST backend + minimal Step 1–6 WebAuthn/verification harness UI (zero Step 7–12 endpoints/pages/stubs) |
| **D8** | **Spec vs. Diagram Conflict Resolution** | **Confirmed:** `docs/SPEC.md` overrides `docs/reference/asset-workflow.png` on all 6 conflicts in `SPEC §7` while preserving the 6-step macro flow and exact 5 roles |

---

## 2. Complete Diagram Audit (Steps 1–6) & Step 6→7 Boundary Contract

### 2.1 Step-by-Step Audit

| Diagram Box / Panel | Observed Diagram Content | Identified Gaps, Vulnerabilities & Ambiguities | Hardening Control Added |
| :--- | :--- | :--- | :--- |
| **1. PURCHASE** | "Asset requirement", "Purchase order", "Asset bought from vendor" → arrow to Step 2. | Conflates PO, physical receipt (GRN), and vendor invoice; allows registering phantom/undelivered goods. No split-PO threshold evasion check, no vendor bank/domain BEC check, no emergency PO accountability, no partial-delivery balance tracking. | Separate `PO` → `GRN` (signed by independent receiver) → `Vendor Invoice` → deterministic **3-Way Match Gate**; rolling-window split-PO detector; OOB verification for vendor bank/tax/domain changes; emergency PO tag + post-facto executive review SLA; collusion risk signals over `(requester, vendor, approver)`. |
| **2. REGISTRATION** | "Admin registers asset in the system", Basic Info, Purchase Info, Warranty, Org Details, "Initial Status *[illegible caption]*" → arrow to Step 3. | **Illegible caption** under Initial Status. No bulk PO explosion; no parent-child kits; raw typed serials allow duplicates (case/whitespace/Unicode homoglyphs) and phantom hardware; no `ownership_type` (risk of depreciating leased/client gear); no DOA return path. | Canonical initial status **`REGISTERED`**; DOA/wrong-spec → `VENDOR_RMA`; bulk PO explosion (`1..N`); `parent_asset_id`; Unicode NFKC + uppercase + strip-punctuation unique serial/tag constraint; `ownership_type` (`OWNED`/`LEASED`/`LOANED`/`CLIENT_OWNED`); `DeviceOnboardingPort` (OAuth 2.0 Device Auth Grant & FDO voucher mocks). |
| **3. FINANCIAL DETAILS & DEPRECIATION SETUP** | Depreciation Method, Useful Life, Salvage Value, Start Date, Annual/Monthly calculation → arrow to Step 4. | No capitalization threshold (`is_capitalized`); single book only (no `BOOK` vs `TAX`); no locked FX/landed cost; no component splits; mutable fields risk retroactive rewriting of closed periods; allows backdating `start_date` before GRN receipt; no anomaly pre-screening; no financial field masking. | Threshold + `OWNED`-only capitalization check; dual books (`BOOK`, `TAX`); locked FX & landed cost; component splits; PG 18 `WITHOUT OVERLAPS` & `PERIOD` temporal FKs + closed-period immutability trigger; `start_date >= grn_received_date`; deterministic accounting rules + type-aware `MlAnomalyScorerPort`; masked views/column privileges for HR/EMPLOYEE. |
| **4. APPROVAL** | "Asset requires approval (As per configuration): COO, CFO, Or Both" → arrow to Step 5. | **No Reject or Return-for-Rework arrow** (dead-end on rejection). Missing cross-step SoD (`po_creator == approver` allowed if ADMIN/exec). **TOCTOU / bait-and-switch:** values edited between COO sign-off and CFO sign-off aren't invalidated. No policy SoD verification, delegation bounds, or decision provenance. | Policy-driven routing (cost, class, dept, vendor risk, emergency flag); cross-step dynamic SoD (`po_creator != grn_receiver != registrar != finance_editor != approver`); SHA-256 canonical payload lock (material edit → `SUPERSEDED`, reset sign-offs); `REWORK_REQUIRED` & `REJECTED` paths; `row_version` CAS; time-boxed non-transitive delegation; immutable decision records pinning evidence hashes + ruleset version; static policy SoD checker & periodic drift review. |
| **5. AVAILABLE (IN)** | "Asset is approved and is now Available and IN (inside company)" → arrow to Step 6. | Skips security/physical readiness (`HARDENING` + firmware/TPM check); no failure `QUARANTINE`. Concurrent Step 6 assignments can double-allocate the same asset. No warehouse bin/rack, tamper-seal, soft reservation TTL, or cycle-count discrepancy tracking. | Mandatory `APPROVED → HARDENING → AVAILABLE_IN` gate (`QUARANTINE` on failure) via RATS-style `TpmAttestationPort` (server nonce + PCR quote + UEFI status); `SELECT ... FOR UPDATE SKIP LOCKED` + DB partial unique index preventing double-allocation; TTL reservations; bin/rack + tamper-seal tracking; surprise cycle-count discrepancy workflow; actor-asset-transition graph risk signals. |
| **6. ASSIGNMENT TO EMPLOYEE** | "Admin / HR Assigns" → "Assignment Record Created (Employee, Dept, Date, Expected Return, Condition, Location Status = IN)" → "Employee Acknowledgement" → "STATUS: ASSIGNED, Location Status: IN". | **No `PENDING_ACK` state**; `Location Status = IN` shown twice; unauthenticated click-ack; no `DISPUTED_CONDITION` return path (orphaned "Report an Issue" in EMPLOYEE roles panel); no timeout/expiry; allows self-assignment; `expected_return_at` not mandatory for temporary staff; no courier/remote handover proofs; no bundle atomicity or shared kiosk mode; no continuous posture handoff. | Explicit `PENDING_ACK` state; WebAuthn/Passkey assertion bound to `(assignment_id, serial_number, condition_hash, nonce, timestamp)` with full Jannett et al. defenses + centralized revocation table; `DISPUTED_CONDITION` → Step 5 with zero employee liability; ack timeout ladder (reminder → manager escalation → auto-expiry); remote/courier flow (seal, OTP, unboxing proof, post-delivery address masking); `assigned_by != assignee_id` unless independent manager countersign; mandatory `expected_return_at` for intern/contractor/loaner; atomic bundles; shared custodian; NIST SP 800-207 continuous posture PDP/PEP check. |
| **ROLES & ACCESS SUMMARY** | `ADMIN` ("Full Access" + all ops), `COO`, `CFO`, `HR / HR ADMIN` (combined box), `EMPLOYEE` ("Report an Issue"). | ADMIN "Full Access" + Edit + Depreciation + Approve/Assign violates SoD. `HR / HR ADMIN` conflates read-only HR tracking with HR Admin operational assignment. COO vs CFO financial field boundary undefined. | Keep **exact 5 roles** (`ADMIN`, `COO`, `CFO`, `HR`, `EMPLOYEE`); differentiate `ADMIN` and `HR` (`HR` vs `HR_ADMIN` capability) exclusively via **ABAC sub-scopes** + SoD; map EMPLOYEE "Report an Issue" to Step 6 `DISPUTED_CONDITION` (pre-ack) and document Step 8 post-ack ownership. |

### 2.2 Explicit Step 6 → Step 7 Boundary Contract (Extension-Safe, Zero MVP Stubs)
Per `SPEC §2` and `AGENTS.md`, Steps 7–12 have **zero endpoints, pages, or stubs** in this module, while schema and domain boundaries guarantee zero refactoring later:
1. **Enum Reservation:** `asset_status_enum` and `location_status_enum` (`IN`, `OUT`) include Step 7–12 values (`UNDER_MAINTENANCE`, `DAMAGED_LOST`, `RETIRED`, `DISPOSAL_PENDING_APPROVAL`, `DISPOSED`) in PostgreSQL DDL, with DB transition triggers/allow-lists rejecting any Step 7–12 transition until future Step 7–12 modules register their transition rules.
2. **Assignment Lifecycle Closure Columns:** `asset_assignments` ships with `closed_at TIMESTAMPTZ NULL`, `close_reason TEXT NULL`, `condition_at_return TEXT NULL`, `superseded_by_assignment_id UUID NULL` (unused by Step 6 writes beyond `PENDING_ACK`/`ASSIGNED_IN`/`EXPIRED`/`DISPUTED`, ready for Step 8 Return/Transfer).
3. **Continuous Posture & Event Outbox Boundary:** Step 6 `posture_evaluations` writes deterministic NIST SP 800-207 PDP/PEP verdicts (`COMPLIANT`, `DRIFT_DETECTED`, `REVOKED_SIGNAL`) and emits immutable domain events (`asset.assigned_in`, `assignment.posture_drift_detected`) to an internal `domain_outbox` table.

---

## 3. Hardened State Machine & RBAC/ABAC + SoD Matrix

### 3.1 Hardened State Machine (Steps 1–6)

```mermaid
stateDiagram-v2
    direction LR
    [*] --> PO_DRAFT: "Step 1 PO Created"
    PO_DRAFT --> PO_APPROVAL_HOLD: "Split-PO or Emergency Flag"
    PO_DRAFT --> PO_APPROVED: "Policy & OOB Vendor Checks Pass"
    PO_APPROVAL_HOLD --> PO_APPROVED: "Executive / Post-Facto Review Pass"
    PO_APPROVED --> GRN_PARTIAL: "Partial Signed GRN"
    GRN_PARTIAL --> GRN_COMPLETE: "Final Signed GRN"
    PO_APPROVED --> GRN_COMPLETE: "Full Signed GRN"
    GRN_PARTIAL --> MATCH_VARIANCE_HOLD: "Invoice Mismatch"
    GRN_COMPLETE --> MATCH_VARIANCE_HOLD: "Invoice Mismatch"
    GRN_COMPLETE --> THREE_WAY_MATCHED: "PO + GRN + Invoice Match"
    MATCH_VARIANCE_HOLD --> THREE_WAY_MATCHED: "CFO Variance Override"

    THREE_WAY_MATCHED --> REGISTERED: "Step 2 Explode & Onboard"
    THREE_WAY_MATCHED --> VENDOR_RMA: "DOA or Wrong Spec"
    REGISTERED --> FINANCIAL_PENDING: "Step 3 Queue"
    FINANCIAL_PENDING --> FINANCIAL_SCREENING_HOLD: "Deterministic or ML Anomaly"
    FINANCIAL_SCREENING_HOLD --> FINANCIAL_CONFIGURED: "CFO Review Cleared"
    FINANCIAL_PENDING --> FINANCIAL_CONFIGURED: "Clean Screening & Valid Start Date"

    FINANCIAL_CONFIGURED --> APPROVAL_PENDING: "Step 4 Routing COO/CFO/Both"
    APPROVAL_PENDING --> SUPERSEDED: "Material Edit Breaks Hash Lock"
    SUPERSEDED --> FINANCIAL_PENDING: "Re-screen & Re-approve"
    APPROVAL_PENDING --> REWORK_REQUIRED: "Approver Return for Rework"
    REWORK_REQUIRED --> FINANCIAL_PENDING: "Fix Financial Setup"
    APPROVAL_PENDING --> REJECTED: "Approver Reject"
    APPROVAL_PENDING --> APPROVED: "Required Sign-Offs + SoD Pass"

    APPROVED --> HARDENING: "Step 5 TPM & UEFI Attestation"
    HARDENING --> QUARANTINE: "Attestation Fail"
    QUARANTINE --> HARDENING: "Remediated & Re-attested"
    HARDENING --> AVAILABLE_IN: "Attestation Pass"
    AVAILABLE_IN --> RESERVED_TTL: "Soft Allocation TTL"
    RESERVED_TTL --> AVAILABLE_IN: "TTL Expired"
    AVAILABLE_IN --> QUARANTINE: "Cycle Count Mismatch"

    AVAILABLE_IN --> PENDING_ACK: "Step 6 Assign (Location IN)"
    RESERVED_TTL --> PENDING_ACK: "Step 6 Claim Reservation"
    PENDING_ACK --> AVAILABLE_IN: "Ack Timeout Auto-Expiry"
    PENDING_ACK --> DISPUTED_CONDITION: "Employee Reports Pre-Ack Issue"
    DISPUTED_CONDITION --> QUARANTINE: "Step 5 Inspection (Zero Employee Liability)"
    PENDING_ACK --> ASSIGNED_IN: "Passkey-Signed Ack (Location IN)"
    ASSIGNED_IN --> [*]: "Step 6->7 Handoff + Posture Loop"
```

### 3.2 RBAC / ABAC + SoD Matrix (Exact 5 Roles)

| Role | ABAC Sub-Scopes | Step 1–6 Allowed Actions | Field Visibility |
| :--- | :--- | :--- | :--- |
| **`ADMIN`** | `admin:procurement`, `admin:registrar`, `admin:finance_ops`, `admin:it_hardening`, `admin:custodian_ops`, `admin:policy_admin`, `admin:audit_reader` | Strictly scoped by assigned sub-scope. Never approves Step 4 gates on objects they touched; never mutates `audit_log`. | `admin:finance_ops` & `admin:procurement`: cost, vendor, FX (vendor bank change requires OOB verifier). Other `ADMIN` scopes: financial columns masked; courier address masked post-delivery. |
| **`COO`** | `exec:coo`, optional `dept_scope` | Read operational & summary financial views; Step 1 post-facto emergency PO review; Step 4 approve/reject/rework; non-transitive time-boxed delegation. | Sees asset identity, depreciation method, `is_capitalized`, `acquisition_cost_total`, `book_value`. Masked from vendor bank/tax IDs and TAX-book schedules. |
| **`CFO`** | `exec:cfo` | Full financial/tax read; Step 1 variance override & OOB vendor bank verification; Step 3 anomaly queue & period close; Step 4 approve/reject/rework & policy drift review. | Full financial visibility (`BOOK` & `TAX`, FX, landed cost, vendor, bank status, book value, accumulated depreciation). |
| **`HR`** (`HR / HR ADMIN`) | `hr:viewer` vs `hr:admin` | `hr:viewer`: view employee assignments & dept assets. `hr:admin`: create Step 6 assignment (`PENDING_ACK`), shared/kiosk custodian ops, track ack timeouts. | **Strictly masked** from purchase cost, vendor, FX, depreciation, accumulated depreciation, and book value. Courier address masked post-delivery. |
| **`EMPLOYEE`** | `self` (optional `kiosk:custodian`) | View **only** own assignments (`assignee_id = app.user_id`), serial number, condition; WebAuthn passkey-signed ack; file `DISPUTED_CONDITION` pre-ack; manage own passkeys with step-up re-auth. | **Strictly masked** from all financial, vendor, cost, depreciation, and other employees' asset records (`FORCE RLS` + masked views). |

### 3.3 Mandatory Separation of Duties (SoD) Rules
1. **Cross-Step Dynamic SoD (Per PO / Asset Lineage):** `po_creator != grn_receiver != vendor_oob_verifier != registrar != finance_editor != approver` (and `coo_approver != cfo_approver` when routing = `BOTH`), enforced in both the deterministic policy engine and PostgreSQL triggers.
2. **Assignment SoD:** `assigned_by != assignee_id` unless an independent manager counter-signs.
3. **Policy-Edit Static SoD (Yang & Hu 2024):** Saving `approval_policies` or `delegations` runs automated conflict verification; self-approval or conflicting paths fail to save.

---

## 4. Schema, API, Ports & Verified Paper Traceability

### 4.1 PostgreSQL 18.7 Schema & Isolation
- `itam_migrator` owns DDL; `itam_app` (`NOSUPERUSER`, `NOCREATEDB`, `NOBYPASSRLS`) executes queries inside transactions wrapped with parameterized `set_config('app.user_id'|'app.role'|'app.scopes'|'app.dept_id', $v, true)`.
- `FORCE ROW LEVEL SECURITY` on all domain tables; `audit_log` blocks `UPDATE`/`DELETE` via DB privileges + trigger; `accounting_periods` & `asset_financial_schedules` use PostgreSQL 18 `WITHOUT OVERLAPS` + `PERIOD` FKs.

### 4.2 Verified Paper-to-Feature Traceability Table (`SPEC §6 & §8.4`)

| Citation | Verification | What the Paper Actually Studies | Mapped System Feature & MVP Status |
| :--- | :--- | :--- | :--- |
| **Schneider dos Santos et al. (2025)**, EPJ Data Science 14:52 | **VERIFIED** | Systematic mapping study of data-driven public procurement fraud detection. | Step 1 split-PO rolling-window & collusion flags — **Built deterministically in MVP**. |
| **Zanolini (2026)**, arXiv:2610.29178 | **VERIFIED** | Correlated failures of AI approval monitors; advocates independent evidence sources. | P1/P2 deterministic gates + `>=2` independent evidence sources — **Built deterministically in MVP**. |
| **Ito (2026)**, IEICE Trans. Inf. & Syst. E109-D(5):594–610 | **VERIFIED** | IoT device onboarding via OAuth 2.0 Device Authorization Grant. | Step 2 `DeviceOnboardingPort` (OAuth Device Flow + FDO voucher) — **Mock/pluggable adapter**. |
| **Gronewald, Rombach, Stephan & Fettke (2026)**, arXiv:2609.18228 | **VERIFIED** | Hybrid rule-based Journal Entry Tests + ML anomaly detection. | Step 3 deterministic rules + pluggable scorer — **Rules built in MVP; ML scorer mock/pluggable**. |
| **Gronewald, Scherer & Mehdiyev (2026)**, arXiv:2610.06133 | **VERIFIED** | Type-aware evaluation of anomaly detectors under fixed review budgets. | Step 3 type-aware CFO review queue across 4 anomaly categories — **Built deterministically in MVP**. |
| **Gronewald et al. (2026)**, Data in Brief 69:113257 | **VERIFIED** | Labeled synthetic ledger dataset methodology with injected anomalies. | Step 3 seeded synthetic asset-financial anomaly fixtures — **Built deterministically in MVP**. |
| **Yang et al. (2024)**, IEEE TKDE 36(9):4428–4442 | **VERIFIED** | Verification of Separation of Duty conflicts in ABAC policies. | Step 4 static SoD conflict checker on policy/delegation save — **Built deterministically in MVP**. |
| **Jain et al. (2026)**, DBSec 2026 | **VERIFIED** | Integrating ABAC into PostgreSQL using a Trusted Execution Environment (TEE). | MVP uses PG 18 `FORCE RLS` + `set_config` (**Built in MVP**); TEE isolation — **Documented only**. |
| **Benoit et al. (2025)**, FPS 2025 LNCS *(published 2025)* | **VERIFIED** | Specificity and confidence metrics to curb over-permissive ABAC policy drift. | Step 4 periodic specificity/confidence permissive-drift review — **Built deterministically in MVP**. |
| **Gorelik et al. (Peacock, 2026)**, arXiv:2601.07402 | **VERIFIED** | UEFI runtime observability using TPM 2.0 PCR extension + AK-signed bundles. | Step 5 RATS-style Attester/Verifier/RP gate (`TpmAttestationPort`) — **Mock/pluggable adapter**. |
| **Gong et al. (2024)**, Computer Networks 254:110757 | **VERIFIED** | Survey of graph-based insider threat detection over actor–asset–transition graphs. | Step 5 actor–asset–transition signal heuristics — **Deterministic heuristics in MVP; GNN documented**. |
| **Tian et al. (2025)**, Cybersecurity | **VERIFIED** | Behavior-sequence insider detection for privilege abuse, identity theft, data leakage. | Insider telemetry schema & deterministic scenario rules — **Deterministic in MVP; ML pluggable**. |
| **Jannett et al. (2026)**, USENIX Security '26, pp. 5039–5058 | **VERIFIED** | Empirical WebAuthn security study exposing replay, downgrade, and overwrite flaws. | Step 6 strict WebAuthn verification + step-up enrollment — **Built deterministically in MVP**. |
| **Giacomello et al. (2026)**, ACM CCS '26 | **VERIFIED** | User study on passkey revocation gaps upon theft and offboarding. | Centralized `passkey_credentials` revocation table + best-effort Signal API — **Built deterministically in MVP**. |
| **Roy et al. (2026)**, arXiv:2610.05782 *(2612.25038 invalid)* | **VERIFIED** | Agentic-ZTA RAG+LLM operationalization of NIST SP 800-207. | Step 6 deterministic NIST SP 800-207 PDP/PEP checks (**Built in MVP**); LLM advisory **Documented only**. |
| **Zhao et al. (2025)**, CCS '25 / arXiv:2509.03821 | **VERIFIED** | Nitro host-level eBPF tamper-evident auditing system. | Same-tx hash-chained externally signed `audit_log` + anchor + CLI (**Built in MVP**); eBPF **Documented only**. |
| **Kengne et al. (2026)**, DBSec 2026 LNCS | **VERIFIED** | INFER temporal insider-risk escalation via weak signal integration. | Rolling per-user temporal risk score triggering step-up review — **Built deterministically in MVP**. |

---

## 5. Threat Model & Verification Strategy
- **Abuse Cases Tested:** Split-PO structuring; forged/single-doc invoice bypass; Unicode/case/whitespace duplicate serials; TOCTOU double-approval & mid-approval bait-and-switch; DBA `audit_log` rewrite/delete; WebAuthn challenge replay, alg downgrade, origin mismatch, cross-user overwrite, revoked passkey use; self-assignment; 10-thread double-allocation race; prompt injection in free-text fields; closed-period depreciation edits; HR/EMPLOYEE financial column reads.
- **Property-Based State-Machine Suite (`fast-check`):** Randomized action sequences verifying all 6 non-negotiable invariants against live PostgreSQL 18.7 (`AVAILABLE_IN` requires approval+hardening; `ASSIGNED_IN` requires unrevoked passkey ack; zero SoD violations; <=1 active assignment/asset; closed periods & non-owned cap invariants intact; `audit-verify` passes 100%).

---

## 6. Seven-Phase Implementation Roadmap

1. **Phase 1 (`phase/1-foundation`):** Toolchain, `postgres:18.7-alpine`, `itam_app`/`itam_migrator` roles, forward-only migration runner, `set_config` RLS harness, hash-chained externally signed `audit_log` + `audit-verify` CLI, lint & secret scan.
2. **Phase 2 (`phase/2-identity-policy`):** 5 roles + ABAC sub-scopes with `FORCE RLS`, WebAuthn passkey lifecycle + centralized revocation + Signal API best-effort, deterministic approval policy engine + static SoD checker, permissive-drift reviewer, dynamic SoD helper, INFER risk scorer.
3. **Phase 3 (`phase/3-step1-procurement`):** Vendors + OOB bank/tax/domain verification, POs + rolling-window split-PO guard + emergency SLA, independent partial GRNs, Invoices, deterministic 3-way match gate + variance hold, collusion indicators.
4. **Phase 4 (`phase/4-steps2-3-reg-fin`):** Step 2 PO explosion, parent-child kits, normalized serial/tag uniqueness, `REGISTERED`/`VENDOR_RMA`, `ownership_type`, `DeviceOnboardingPort` mocks; Step 3 PG 18 `WITHOUT OVERLAPS` + `PERIOD` FKs, dual books, FX lock, components, deterministic + type-aware `MlAnomalyScorerPort`, CFO review queue, HR/EMPLOYEE/COO masked views, synthetic anomaly fixtures.
5. **Phase 5 (`phase/5-step4-approval`):** Policy-driven COO/CFO/Both routing, cross-step dynamic SoD trigger + app guard, SHA-256 payload hash lock (`SUPERSEDED`), reject/rework, partial-lot approval, non-transitive delegation, `row_version` CAS, immutable `approval_decisions`.
6. **Phase 6 (`phase/6-steps5-6-inv-assign`):** Step 5 `HARDENING` → `AVAILABLE_IN`/`QUARANTINE`, `TpmAttestationPort` mock, `FOR UPDATE SKIP LOCKED` + TTL reservations, bin/rack/seal, cycle counts, graph signals; Step 6 `PENDING_ACK` → passkey ack → `ASSIGNED_IN`, courier/remote + address masking, `DISPUTED_CONDITION`, timeout ladder, self-assignment block, mandatory temporary return date, atomic bundles, kiosk custodian, NIST SP 800-207 continuous posture PDP/PEP, minimal WebAuthn harness UI, formal Step 6→7 boundary verification.
7. **Phase 7 (`phase/7-adversarial-release`):** `fast-check` property-based state-machine fuzz suite, full abuse-case regression suite, synthetic dataset evaluation, end-to-end `audit-verify` drill, `docs/ARCHITECTURE.md`, `README.md`.
