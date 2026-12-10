# Design Document

## Overview and Architecture

The service is a multi-tenant user and access-management API implemented in Go. Gin HTTP handlers validate and translate requests, domain services enforce business rules, PostgreSQL stores durable state, and Redis caches effective permissions. Dependencies are constructed in `cmd/api/main.go`; PostgreSQL access uses `pgx/v5` and a connection pool. The code keeps HTTP, authentication/authorization, and domain concerns in separate packages, but service methods currently issue SQL directly rather than using a separate repository layer.

The main data model is shown in [er-diagram.md](./er-diagram.md). A user is a global identity and can join multiple tenants through `tenant_users`. Roles belong to one tenant; permissions are global resource/action pairs that can be attached to tenant roles. Refresh-token records and audit logs are also persisted in PostgreSQL. Database migrations create the schema, constraints, seed data, and user-search indexes.

## Tenant Isolation

The selected tenant is established at login using a tenant code and is then carried in a signed access token. Protected API requests take the user and tenant IDs from validated token claims, not from client-supplied tenant headers, query parameters, paths, or request bodies. Services include the token tenant in tenant-owned reads and writes, and authorization checks require an active user, tenant, and membership.

The shared-schema model is enforced in application queries and reinforced by database constraints. In particular, `user_roles` has composite foreign keys to both the tenant membership and the role, preventing assignment across tenants even if IDs are mixed accidentally. Memberships are unique per `(tenant_id, user_id)`. PostgreSQL row-level security is not currently enabled, so every new tenant-owned query must preserve explicit tenant scoping. The shared-user model also means profile and email identity are global; a user cannot have separate tenant-specific profiles or duplicate email identities.

## RBAC and Authorization

Roles are tenant-scoped and uniquely named within their tenant. Each role grants a set of global permissions, represented as `resource:action` codes. A user's effective permissions are resolved through `user_roles -> roles -> role_permissions -> permissions`. Protected routes declare the required permission in middleware, while services additionally scope the target data to the authenticated tenant.

Effective permission lists are cached in Redis under a tenant-and-user-specific key with a configurable TTL. A cold cache is populated from PostgreSQL; role and permission changes invalidate affected keys. Authorization fails closed when Redis or PostgreSQL cannot provide a verifiable permission result. Cache invalidation follows the database commit, so a Redis failure can leave stale permissions until the TTL expires and can return an error even though the database mutation already committed.

## Access and Refresh Tokens

Access tokens are short-lived JWTs signed with HS256. They contain the subject (user ID), tenant ID, issuer, audience, issued/expiry times, and a token ID. Validation restricts accepted algorithms and checks issuer and audience. The signing secret and token lifetimes are configuration values; production startup requires an explicit JWT secret.

Refresh tokens are opaque, cryptographically random values. Only their SHA-256 hashes are stored in PostgreSQL. Refresh rotates the token in a transaction, locks the token row to prevent concurrent reuse, and checks that the user, membership, and tenant remain active. Reuse of a revoked token revokes the user's remaining active refresh tokens for that tenant. This provides server-side revocation and reuse detection, at the cost of a database lookup and write during refresh.

## Scaling, Trade-offs, and Next Steps

The API is stateless between requests and can run as multiple replicas behind a load balancer; PostgreSQL and Redis are shared services. Connection pools, tenant-oriented indexes, and trigram indexes support database access and user search. In the current Docker Compose setup, PostgreSQL and Redis are single instances, so they remain availability and throughput bottlenecks. Horizontal API scaling also increases aggregate database connections, which must be bounded across replicas.

The shared-schema approach keeps operations and cross-tenant user identity simple, but requires disciplined tenant predicates and allows resource contention between tenants. The application-level isolation approach is simpler than enabling row-level security, but RLS could provide defense in depth against a missed predicate. Redis reduces repeated permission queries, but introduces cache consistency and availability trade-offs. Opaque refresh tokens are revocable and reusable only through rotation, but unlike stateless access tokens require persistent storage.

Recommended next steps are to add PostgreSQL row-level security or equivalent automated tenant-scope safeguards; move SQL behind repository interfaces as the domain grows; make cache invalidation resilient (for example, with a transactional outbox); and add production observability, database backup/recovery procedures, and load testing. If measured growth requires it, evaluate read replicas and tenant-aware partitioning or isolation. These are future improvements, not current guarantees.
