CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    code VARCHAR(50) NOT NULL UNIQUE,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    email VARCHAR(254) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    deleted_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tenant_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id)
);

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    resource VARCHAR(80) NOT NULL,
    action VARCHAR(80) NOT NULL,
    UNIQUE (resource, action)
);

CREATE TABLE user_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_users(tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NULL REFERENCES tenants(id) ON DELETE SET NULL,
    actor_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(120) NOT NULL,
    target_type VARCHAR(80) NOT NULL,
    target_id UUID NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_active_email ON users (lower(email)) WHERE deleted_at IS NULL;
CREATE INDEX idx_tenant_users_tenant ON tenant_users (tenant_id, status);
CREATE INDEX idx_tenant_users_user ON tenant_users (user_id);
CREATE INDEX idx_roles_tenant ON roles (tenant_id, name);
CREATE INDEX idx_user_roles_user ON user_roles (tenant_id, user_id);
CREATE INDEX idx_role_permissions_role ON role_permissions (role_id);
CREATE INDEX idx_refresh_tokens_lookup ON refresh_tokens (token_hash) WHERE revoked_at IS NULL;
CREATE INDEX idx_refresh_tokens_user_tenant ON refresh_tokens (user_id, tenant_id);
CREATE INDEX idx_audit_logs_tenant_created ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs (tenant_id, action);

INSERT INTO tenants (id, name, code, status) VALUES
('11111111-1111-1111-1111-111111111111','Acme Corporation','acme','active'),
('22222222-2222-2222-2222-222222222222','Beta Technologies','beta','active');

INSERT INTO users (id, name, email, password_hash, status) VALUES
('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1','Acme Admin','admin@acme.test',crypt('Password123!', gen_salt('bf', 10)),'active'),
('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2','Acme Manager','manager@acme.test',crypt('Password123!', gen_salt('bf', 10)),'active'),
('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3','Acme Viewer','viewer@acme.test',crypt('Password123!', gen_salt('bf', 10)),'active'),
('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1','Beta Admin','admin@beta.test',crypt('Password123!', gen_salt('bf', 10)),'active'),
('cccccccc-cccc-cccc-cccc-ccccccccccc1','Shared User','shared@test',crypt('Password123!', gen_salt('bf', 10)),'active');

INSERT INTO tenant_users (tenant_id, user_id) VALUES
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1'),
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2'),
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3'),
('22222222-2222-2222-2222-222222222222','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1'),
('11111111-1111-1111-1111-111111111111','cccccccc-cccc-cccc-cccc-ccccccccccc1'),
('22222222-2222-2222-2222-222222222222','cccccccc-cccc-cccc-cccc-ccccccccccc1');

INSERT INTO permissions (resource, action) VALUES
('user','create'),('user','read'),('user','update'),('user','delete'),
('role','create'),('role','read'),('role','update'),('role','delete'),('role','assign'),
('permission','assign'),('audit','read'),
('membership','create'),('membership','read'),('membership','update'),
('tenant','read'),('tenant','update');

INSERT INTO roles (id, tenant_id, name, description) VALUES
('11111111-aaaa-0000-0000-000000000001','11111111-1111-1111-1111-111111111111','Admin','Full tenant administrator'),
('11111111-aaaa-0000-0000-000000000002','11111111-1111-1111-1111-111111111111','Manager','User and membership manager'),
('11111111-aaaa-0000-0000-000000000003','11111111-1111-1111-1111-111111111111','Viewer','Read-only tenant viewer'),
('22222222-aaaa-0000-0000-000000000001','22222222-2222-2222-2222-222222222222','Admin','Full tenant administrator'),
('22222222-aaaa-0000-0000-000000000002','22222222-2222-2222-2222-222222222222','Manager','User and membership manager'),
('22222222-aaaa-0000-0000-000000000003','22222222-2222-2222-2222-222222222222','Viewer','Read-only tenant viewer');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN permissions p WHERE r.name='Admin';

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.resource || ':' || p.action IN
('user:create','user:read','user:update','membership:create','membership:read','membership:update','role:read')
WHERE r.name='Manager';

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON p.resource || ':' || p.action IN
('user:read','membership:read','role:read')
WHERE r.name='Viewer';

INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1','11111111-aaaa-0000-0000-000000000001'),
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2','11111111-aaaa-0000-0000-000000000002'),
('11111111-1111-1111-1111-111111111111','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3','11111111-aaaa-0000-0000-000000000003'),
('22222222-2222-2222-2222-222222222222','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1','22222222-aaaa-0000-0000-000000000001'),
('11111111-1111-1111-1111-111111111111','cccccccc-cccc-cccc-cccc-ccccccccccc1','11111111-aaaa-0000-0000-000000000003'),
('22222222-2222-2222-2222-222222222222','cccccccc-cccc-cccc-cccc-ccccccccccc1','22222222-aaaa-0000-0000-000000000002');
