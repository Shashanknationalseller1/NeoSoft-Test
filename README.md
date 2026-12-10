# Multi-Tenant User Management API

Production-oriented Go + PostgreSQL API for tenant-scoped users, memberships, authentication, RBAC, refresh tokens, audit logs, Redis permission caching, and OpenAPI docs.

## Stack

- Go 1.25, Gin, pgx/v5, PostgreSQL 16, Redis 7
- JWT access tokens and opaque refresh tokens
- bcrypt password hashing
- golang-migrate SQL migrations
- Docker Compose for API, PostgreSQL, Redis, and migrations

## Run

```sh
docker compose up --build -d
docker compose ps
docker compose logs -f api
```

Health checks:

```sh
curl http://localhost:8080/health
curl http://localhost:8080/ready
```

Stop:

```sh
docker compose down
```

## Seed Credentials

Development password for all seeded users: `Password123!`

- `admin@acme.test` / tenant `acme`
- `manager@acme.test` / tenant `acme`
- `viewer@acme.test` / tenant `acme`
- `admin@beta.test` / tenant `beta`
- `shared@test` belongs to both tenants with different roles

These credentials are development-only.

## Example Requests

```sh
curl -s http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@acme.test","password":"Password123!","tenant_code":"acme"}'
```

Use the returned access token:

```sh
curl http://localhost:8080/api/v1/users \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Create a tenant with the platform key:

```sh
curl -X POST http://localhost:8080/api/v1/tenants \
  -H "X-Platform-API-Key: dev-platform-key" \
  -H "Content-Type: application/json" \
  -d '{"name":"Gamma Labs","code":"gamma","initial_admin":{"name":"Gamma Admin","email":"admin@gamma.test","password":"ChangeThis123!"}}'
```

Tenant creation also creates the first user, tenant membership, and tenant-scoped
Admin role in one transaction. The new administrator can then log in with the
new tenant code and manage memberships and roles within that tenant.

Tenant reads and updates are limited to the tenant in the access token.
Updating or soft-deleting a user who still has an active membership in another
tenant returns `409 Conflict`, since user profile fields are shared across
tenants. Deactivate the other memberships before modifying or deleting the account.

## Main Endpoints

- `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`
- `POST|GET /api/v1/tenants`
- `GET|PUT /api/v1/tenants/:id`
- `PATCH /api/v1/tenants/:id/status`
- `POST|GET /api/v1/users`
- `GET|PUT|DELETE /api/v1/users/:id`
- `POST|GET /api/v1/memberships`
- `PATCH|DELETE /api/v1/memberships/:userId`
- `POST|GET /api/v1/roles`
- `GET|PUT|DELETE /api/v1/roles/:id`
- `POST|GET /api/v1/roles/:id/permissions`
- `POST|GET /api/v1/users/:id/roles`
- `DELETE /api/v1/users/:id/roles/:roleId`
- `GET /api/v1/audit-logs`

## Swagger

Open Swagger UI at:

```text
http://localhost:8080/swagger
```

The OpenAPI file is at [docs/openapi.yaml](docs/openapi.yaml).

## Tests

The host does not need Go installed. Run checks inside Docker:

```sh
docker run --rm -v "${PWD}:/app" -w /app golang:1.25-alpine sh -c "go mod tidy && go vet ./... && go test ./..."
```

Integration tests are behind the `integration` build tag and expect migrated PostgreSQL and Redis:

```sh
docker run --rm --network neosoft-test_default -v "${PWD}:/app" -w /app \
  -e INTEGRATION_DATABASE_URL='postgres://app:local_dev_only@postgres:5432/multitenant?sslmode=disable' \
  -e INTEGRATION_REDIS_ADDR='redis:6379' \
  golang:1.25-alpine sh -c "go test -tags=integration ./internal/integration"
```

## Migrations

Migrations live in [migrations](migrations). Docker Compose runs `migrate/migrate` automatically before the API starts.

## Security Notes

Tenant context is derived only from JWT claims. Tenant-owned queries include the
token tenant ID, and composite foreign keys block cross-tenant role assignment.
Refresh tokens are stored as SHA-256 hashes only, passwords are bcrypt-hashed,
and Redis permission cache is invalidated after authorization changes.
