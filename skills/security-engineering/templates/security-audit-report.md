# Security Audit Report — `<Project Name>`

- **Audit Date:** `YYYY-MM-DD`
- **Target Commit / Branch:** `<commit-sha> (<branch>)`
- **Runtime Stack:** `<Java Version> / <Spring Boot Version> / <Build Tool>`
- **Scope Audited:** `<X / X files (100%)>`

---

## 1. Executive Summary
Summarize overall security posture, finding counts by severity (`Critical`, `High`, `Medium`, `Low`, `Informational`), and release readiness.

## 2. Project Inventory & Attack Surface
| Area | Components / Paths | Notes |
| :--- | :--- | :--- |
| Entry Controllers | `...` | Public vs RBAC routes |
| Security Filters | `...` | Filter chain ordering |
| Persistence | `...` | Entities, indexes, sensitive columns |
| External Integrations | `...` | SMTP, OAuth2, Webhooks, Storage |

## 3. Architecture & Trust Boundaries
Include Mermaid sequence/data-flow diagrams covering authentication, token issuance/rotation, RBAC enforcement, and persistence boundaries.

## 4. Confirmed Findings Summary
| Finding ID | Severity | Category (CWE / OWASP) | Location | Status |
| :--- | :---: | :--- | :--- | :---: |
| `SEC-01` | Critical | `CWE-...` | `path/to/File.java#L10` | Remediated / Open |

## 5. Detailed Findings
For each finding, document:
- **Root Cause & Evidence**
- **Exploitability & Business Impact**
- **Remediation Applied & Regression Test ID**
