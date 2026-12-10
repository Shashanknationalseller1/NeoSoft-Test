# ER Diagram

```mermaid
erDiagram
    tenants ||--o{ tenant_users : has
    users ||--o{ tenant_users : joins
    tenants ||--o{ roles : owns
    tenant_users ||--o{ user_roles : receives
    roles ||--o{ user_roles : assigned
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : included
    users ||--o{ refresh_tokens : owns
    tenants ||--o{ refresh_tokens : scopes
    tenants ||--o{ audit_logs : records
    users ||--o{ audit_logs : acts

    tenants {
      uuid id PK
      varchar name
      varchar code UK
      varchar status
      timestamptz created_at
      timestamptz updated_at
    }
    users {
      uuid id PK
      varchar name
      varchar email UK
      text password_hash
      varchar status
      timestamptz deleted_at
      timestamptz created_at
      timestamptz updated_at
    }
    tenant_users {
      uuid id PK
      uuid tenant_id FK
      uuid user_id FK
      varchar status
      timestamptz created_at
      timestamptz updated_at
    }
    roles {
      uuid id PK
      uuid tenant_id FK
      varchar name
      text description
      timestamptz created_at
      timestamptz updated_at
    }
    permissions {
      uuid id PK
      varchar resource
      varchar action
    }
    user_roles {
      uuid id PK
      uuid tenant_id FK
      uuid user_id FK
      uuid role_id FK
      timestamptz created_at
    }
    role_permissions {
      uuid role_id FK
      uuid permission_id FK
    }
    refresh_tokens {
      uuid id PK
      uuid user_id FK
      uuid tenant_id FK
      char token_hash
      timestamptz expires_at
      timestamptz revoked_at
      timestamptz created_at
    }
    audit_logs {
      uuid id PK
      uuid tenant_id FK
      uuid actor_id FK
      varchar action
      varchar target_type
      uuid target_id
      jsonb metadata
      timestamptz created_at
    }
```

`tenant_users` is unique on `(tenant_id, user_id)`. `roles` is unique on `(tenant_id, name)`, and `user_roles` is unique on `(tenant_id, user_id, role_id)`. Composite foreign keys from `user_roles` to `tenant_users` and `roles` enforce that a role assignment belongs to the same tenant as the membership. Users are global identities that may belong to multiple tenants; permissions are global resource/action pairs.
