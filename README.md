# TrustVault — Zero-Trust Document Sharing & Tamper-Evident Audit Platform

TrustVault is a security-first document management platform built with Node.js, Express, and PostgreSQL (Neon), featuring strict Role-Based Access Control (RBAC), cryptographic SHA-256 hash-chained audit logging, and automated security testing.

## Core Security Architecture
- **Authentication & Session Hardening:** Password hashing via `bcryptjs`, HTTP security headers via `helmet`, and stateless JWT authentication (`HttpOnly` cookies / Bearer tokens).
- **Strict Ownership & IDOR Prevention:** Every document query enforces owner or explicit `document_shares` permission checks at the SQL layer.
- **Tamper-Evident SHA-256 Audit Chain:** Every sensitive action (`UPLOAD`, `VIEW`, `DOWNLOAD`, `SHARE`, `REVOKE`, `DELETE_DOC`) records a canonical JSON payload chained to the previous entry's SHA-256 hash (`GENESIS_00000000` root).
- **Database-Level Immutability:** PostgreSQL triggers block any direct `UPDATE` or `DELETE` modifications on `audit_logs`.

## Local Setup & Testing
1. Clone repository & install dependencies:
   ```bash
   npm install