-- Crew HRMS - Auth and Platform schema (global, all countries)
-- Apply manually before deploying code (PRD 5: migrations are never applied automatically).
-- In local docker-compose this file runs automatically on first Postgres start.

BEGIN;

CREATE EXTENSION IF NOT EXISTS citext;

CREATE SCHEMA IF NOT EXISTS platform;
CREATE SCHEMA IF NOT EXISTS security;
CREATE SCHEMA IF NOT EXISTS workforce;

-- ---------------------------------------------------------------- tenancy (PRD A2)
CREATE TABLE IF NOT EXISTS platform.tenants (
    tenant_id          BIGSERIAL PRIMARY KEY,
    name               TEXT        NOT NULL,
    country_code       CHAR(2)     NOT NULL DEFAULT 'IN',
    status             TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'TRIAL', 'SUSPENDED')),
    -- comma list of: phone_otp, email_otp, password, google, microsoft
    login_methods      TEXT        NOT NULL DEFAULT 'phone_otp,email_otp,password,google,microsoft',
    enforce_admin_mfa  BOOLEAN     NOT NULL DEFAULT TRUE,
    trial_ends_at      TIMESTAMPTZ,
    attribution        JSONB,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS platform.companies (
    company_id    BIGSERIAL PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES platform.tenants (tenant_id),
    name          TEXT        NOT NULL,
    country_code  CHAR(2)     NOT NULL DEFAULT 'IN',
    is_active     BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_companies_tenant ON platform.companies (tenant_id);

-- Minimal stub so auth can check "employee still active" (PRD A1.5).
-- Your existing India workforce.employees table already satisfies this; IF NOT EXISTS keeps it untouched.
CREATE TABLE IF NOT EXISTS workforce.employees (
    employee_id        BIGSERIAL PRIMARY KEY,
    tenant_id          BIGINT      NOT NULL,
    company_id         BIGINT      NOT NULL,
    employee_code      TEXT        NOT NULL,
    full_name          TEXT        NOT NULL,
    is_active          BOOLEAN     NOT NULL DEFAULT TRUE,
    employment_status  TEXT        NOT NULL DEFAULT 'ACTIVE',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, employee_code)
);

-- ---------------------------------------------------------------- identity
-- One row per human. Phone is stored in E.164 so numbers from every country are unique and comparable.
CREATE TABLE IF NOT EXISTS security.accounts (
    account_id                BIGSERIAL PRIMARY KEY,
    full_name                 TEXT        NOT NULL DEFAULT '',
    email                     CITEXT UNIQUE,
    email_verified_at         TIMESTAMPTZ,
    phone_e164                TEXT UNIQUE CHECK (phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
    phone_verified_at         TIMESTAMPTZ,
    password_hash             TEXT,                       -- argon2id
    password_updated_at       TIMESTAMPTZ,
    mfa_totp_secret           TEXT,                       -- AES-256-GCM sealed
    mfa_enabled_at            TIMESTAMPTZ,
    sessions_allowed          INT         NOT NULL DEFAULT 0 CHECK (sessions_allowed >= 0), -- 0 = unlimited (PRD A1.8)
    status                    TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    failed_password_attempts  INT         NOT NULL DEFAULT 0,
    locked_until              TIMESTAMPTZ,
    last_login_at             TIMESTAMPTZ,
    preferred_locale          TEXT        NOT NULL DEFAULT 'en',
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT accounts_has_identifier CHECK (email IS NOT NULL OR phone_e164 IS NOT NULL)
);

-- Membership of an account in a tenant (PRD security.users).
CREATE TABLE IF NOT EXISTS security.users (
    user_id      BIGSERIAL PRIMARY KEY,
    account_id   BIGINT      NOT NULL REFERENCES security.accounts (account_id),
    tenant_id    BIGINT      NOT NULL REFERENCES platform.tenants (tenant_id),
    company_id   BIGINT      NOT NULL DEFAULT 0,   -- 0 = tenant-wide (PRD A2.1)
    employee_id  BIGINT,
    status       TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    is_debug     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_by   BIGINT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, tenant_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_employee ON security.users (tenant_id, employee_id) WHERE employee_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_users_tenant ON security.users (tenant_id, status);

-- Google / Microsoft sign-in links.
CREATE TABLE IF NOT EXISTS security.oauth_identities (
    id            BIGSERIAL PRIMARY KEY,
    account_id    BIGINT      NOT NULL REFERENCES security.accounts (account_id) ON DELETE CASCADE,
    provider      TEXT        NOT NULL CHECK (provider IN ('google', 'microsoft')),
    subject       TEXT        NOT NULL,
    email         CITEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ,
    UNIQUE (provider, subject),
    UNIQUE (account_id, provider)
);

-- ---------------------------------------------------------------- devices and sessions (PRD A1, A8)
CREATE TABLE IF NOT EXISTS security.devices (
    id            BIGSERIAL PRIMARY KEY,
    account_id    BIGINT      NOT NULL REFERENCES security.accounts (account_id) ON DELETE CASCADE,
    device_id     TEXT        NOT NULL,
    name          TEXT        NOT NULL DEFAULT '',
    platform      TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL DEFAULT 'APPROVED' CHECK (status IN ('APPROVED', 'PENDING', 'REJECTED')),
    approved_by   BIGINT,
    approved_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, device_id)
);
CREATE INDEX IF NOT EXISTS ix_devices_status ON security.devices (status);

CREATE TABLE IF NOT EXISTS security.refresh_tokens (
    session_id       UUID PRIMARY KEY,
    account_id       BIGINT      NOT NULL REFERENCES security.accounts (account_id) ON DELETE CASCADE,
    token_hash       TEXT        NOT NULL UNIQUE,   -- sha256 of refresh token, rotated on every use
    prev_token_hash  TEXT,                          -- for refresh-token reuse detection
    device_id        TEXT,
    device_name      TEXT,
    request_from     TEXT        NOT NULL DEFAULT 'WEB' CHECK (request_from IN ('WEB', 'APP', 'VISION', 'CONNECTOR')),
    user_agent       TEXT        NOT NULL DEFAULT '',
    ip               TEXT        NOT NULL DEFAULT '',
    fcm_token        TEXT,
    amr              TEXT        NOT NULL DEFAULT '',
    mfa              BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ,                   -- NULL for VISION / CONNECTOR (PRD A1.4)
    revoked_at       TIMESTAMPTZ,
    revoke_reason    TEXT
);
CREATE INDEX IF NOT EXISTS ix_sessions_account_live ON security.refresh_tokens (account_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_sessions_prev_hash ON security.refresh_tokens (prev_token_hash);

CREATE TABLE IF NOT EXISTS security.mfa_recovery_codes (
    id          BIGSERIAL PRIMARY KEY,
    account_id  BIGINT      NOT NULL REFERENCES security.accounts (account_id) ON DELETE CASCADE,
    code_hash   TEXT        NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, code_hash)
);

-- ---------------------------------------------------------------- roles and permissions (PRD A3)
CREATE TABLE IF NOT EXISTS security.roles (
    role_id      BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT      NOT NULL REFERENCES platform.tenants (tenant_id),
    company_id   BIGINT      NOT NULL DEFAULT 0,
    name         TEXT        NOT NULL,
    description  TEXT        NOT NULL DEFAULT '',
    is_system    BOOLEAN     NOT NULL DEFAULT FALSE,
    system_key   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_roles_name ON security.roles (tenant_id, company_id, lower(name));
CREATE UNIQUE INDEX IF NOT EXISTS ux_roles_system ON security.roles (tenant_id, system_key) WHERE system_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS security.permissions (
    permission_id  BIGSERIAL PRIMARY KEY,
    code           TEXT    NOT NULL UNIQUE CHECK (code ~ '^[a-z_]+\.[a-z_]+\.[a-z_]+$'),
    module         TEXT    NOT NULL,
    resource       TEXT    NOT NULL,
    action         TEXT    NOT NULL,
    description    TEXT    NOT NULL DEFAULT '',
    is_system      BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS security.role_permissions (
    role_id        BIGINT NOT NULL REFERENCES security.roles (role_id) ON DELETE CASCADE,
    permission_id  BIGINT NOT NULL REFERENCES security.permissions (permission_id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS security.user_role_assignments (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT      NOT NULL REFERENCES security.users (user_id) ON DELETE CASCADE,
    role_id       BIGINT      NOT NULL REFERENCES security.roles (role_id),
    scope         TEXT        NOT NULL DEFAULT 'GLOBAL',
    scope_ref_id  BIGINT      NOT NULL DEFAULT 0,
    created_by    BIGINT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, role_id, scope, scope_ref_id)
);
CREATE INDEX IF NOT EXISTS ix_ura_role ON security.user_role_assignments (role_id);

-- ---------------------------------------------------------------- audit (PRD A7), append-only
CREATE TABLE IF NOT EXISTS security.audit_logs (
    audit_id          BIGSERIAL PRIMARY KEY,
    tenant_id         BIGINT,          -- NULL for account-level events such as login
    actor_account_id  BIGINT,
    actor_user_id     BIGINT,
    entity            TEXT        NOT NULL,
    entity_id         TEXT        NOT NULL DEFAULT '',
    action            TEXT        NOT NULL,
    before            JSONB,
    after             JSONB,
    ip                TEXT        NOT NULL DEFAULT '',
    user_agent        TEXT        NOT NULL DEFAULT '',
    request_id        TEXT        NOT NULL DEFAULT '',
    request_from      TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_audit_tenant_time ON security.audit_logs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_actor_time ON security.audit_logs (actor_account_id, created_at DESC);

CREATE OR REPLACE FUNCTION security.audit_logs_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security.audit_logs is append-only';
END
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON security.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON security.audit_logs
    FOR EACH ROW EXECUTE FUNCTION security.audit_logs_immutable();

COMMIT;
