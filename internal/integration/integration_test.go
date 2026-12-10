//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"NeoSoft-Test/internal/auth"
	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/permission"
	"NeoSoft-Test/internal/response"
	"NeoSoft-Test/internal/role"
	"NeoSoft-Test/internal/tenant"
	"NeoSoft-Test/internal/user"
)

func TestSeededTenantLoginAndPermission(t *testing.T) {
	db, cache := integrationDependencies(t)
	jwtManager := auth.NewJWTManager("integration-secret-with-more-than-32-bytes", "issuer", "aud", time.Minute)
	authSvc := auth.NewService(db, jwtManager, time.Hour)
	session, err := authSvc.Login(context.Background(), "shared@test", "Password123!", "acme")
	if err != nil {
		t.Fatalf("login acme: %v", err)
	}
	claims, err := jwtManager.ValidateAccessToken(session.AccessToken)
	if err != nil {
		t.Fatalf("validate token: %v", err)
	}
	permSvc := permission.NewService(db, cache, time.Minute)
	ok, err := permSvc.HasPermission(context.Background(), claims.TenantID, claims.Subject, "user:read")
	if err != nil {
		t.Fatalf("permission: %v", err)
	}
	if !ok {
		t.Fatal("expected shared acme viewer to have user:read")
	}
}

func TestTenantScopeAndCrossTenantRolesReturn404(t *testing.T) {
	db, cache := integrationDependencies(t)
	gin.SetMode(gin.TestMode)
	jwtManager := auth.NewJWTManager("integration-secret-with-more-than-32-bytes", "issuer", "aud", time.Minute)
	token, _, err := jwtManager.GenerateAccessToken(
		"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1",
		"11111111-1111-1111-1111-111111111111",
	)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}
	permSvc := permission.NewService(db, cache, time.Minute)
	r := gin.New()
	protected := r.Group("")
	protected.Use(middleware.Auth(jwtManager))
	protected.GET("/tenants", middleware.RequirePermission(permSvc, "tenant:read"), tenant.NewHandler(tenant.NewService(db)).List)
	protected.GET("/tenants/:id", middleware.RequirePermission(permSvc, "tenant:read"), tenant.NewHandler(tenant.NewService(db)).Get)
	protected.GET("/users/:id/roles", middleware.RequirePermission(permSvc, "role:read"), role.NewHandler(role.NewService(db, permSvc)).UserRoles)

	listResponse := performRequest(r, http.MethodGet, "/tenants", token)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("expected tenant list status 200, got %d: %s", listResponse.Code, listResponse.Body.String())
	}
	var listBody struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &listBody); err != nil {
		t.Fatalf("decode tenant list: %v", err)
	}
	if len(listBody.Data) != 1 {
		t.Fatalf("expected only the token tenant in list, got %d tenants", len(listBody.Data))
	}

	tenantResponse := performRequest(r, http.MethodGet, "/tenants/22222222-2222-2222-2222-222222222222", token)
	if tenantResponse.Code != http.StatusNotFound {
		t.Fatalf("expected cross-tenant tenant lookup to return 404, got %d", tenantResponse.Code)
	}
	roleResponse := performRequest(r, http.MethodGet, "/users/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1/roles", token)
	if roleResponse.Code != http.StatusNotFound {
		t.Fatalf("expected cross-tenant role lookup to return 404, got %d", roleResponse.Code)
	}
	err = user.NewService(db, permSvc).Delete(context.Background(),
		"11111111-1111-1111-1111-111111111111",
		"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1",
		"cccccccc-cccc-cccc-cccc-ccccccccccc1",
	)
	if !errors.Is(err, response.ErrConflict) {
		t.Fatalf("expected deleting a user shared with another active tenant to conflict, got %v", err)
	}
	_, err = user.NewService(db, permSvc).Update(context.Background(),
		"11111111-1111-1111-1111-111111111111",
		"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1",
		"cccccccc-cccc-cccc-cccc-ccccccccccc1",
		user.UpdateRequest{Name: "Shared User", Status: "inactive"},
	)
	if !errors.Is(err, response.ErrConflict) {
		t.Fatalf("expected updating a shared account to conflict, got %v", err)
	}
}

func TestTenantCreationBootstrapsAdministrator(t *testing.T) {
	db, cache := integrationDependencies(t)
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	code := "integration-" + suffix
	email := "admin-" + suffix + "@integration.test"
	service := tenant.NewService(db)
	created, err := service.Create(ctx, tenant.CreateRequest{
		Name: "Integration Tenant",
		Code: code,
		InitialAdmin: &tenant.InitialAdminRequest{
			Name:     "Integration Admin",
			Email:    email,
			Password: "Integration123!",
		},
	}, nil)
	if err != nil {
		t.Fatalf("create tenant with initial administrator: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(ctx, `DELETE FROM tenants WHERE id=$1`, created.ID); err != nil {
			t.Errorf("delete integration tenant: %v", err)
		}
		if _, err := db.Exec(ctx, `DELETE FROM users WHERE lower(email)=lower($1)`, email); err != nil {
			t.Errorf("delete integration administrator: %v", err)
		}
	})

	jwtManager := auth.NewJWTManager("integration-secret-with-more-than-32-bytes", "issuer", "aud", time.Minute)
	session, err := auth.NewService(db, jwtManager, time.Hour).Login(ctx, email, "Integration123!", code)
	if err != nil {
		t.Fatalf("login as initial administrator: %v", err)
	}
	claims, err := jwtManager.ValidateAccessToken(session.AccessToken)
	if err != nil {
		t.Fatalf("validate initial administrator access token: %v", err)
	}
	if claims.TenantID != created.ID {
		t.Fatalf("expected token tenant %q, got %q", created.ID, claims.TenantID)
	}
	hasPermission, err := permission.NewService(db, cache, time.Minute).HasPermission(ctx, claims.TenantID, claims.Subject, "user:create")
	if err != nil {
		t.Fatalf("check initial administrator permission: %v", err)
	}
	if !hasPermission {
		t.Fatal("expected initial administrator to receive user:create")
	}
	if _, err := db.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, created.ID); err != nil {
		t.Fatalf("suspend integration tenant: %v", err)
	}
	_, err = auth.NewService(db, jwtManager, time.Hour).Me(ctx, claims.Subject, claims.TenantID)
	if !errors.Is(err, auth.ErrInactive) {
		t.Fatalf("expected suspended tenant profile request to be inactive, got %v", err)
	}
}

func integrationDependencies(t *testing.T) (*pgxpool.Pool, *redis.Client) {
	t.Helper()
	dbURL := os.Getenv("INTEGRATION_DATABASE_URL")
	redisAddr := os.Getenv("INTEGRATION_REDIS_ADDR")
	if dbURL == "" || redisAddr == "" {
		t.Skip("set INTEGRATION_DATABASE_URL and INTEGRATION_REDIS_ADDR")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	cache := redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := cache.Ping(ctx).Err(); err != nil {
		_ = cache.Close()
		db.Close()
		t.Fatalf("redis: %v", err)
	}
	t.Cleanup(func() {
		_ = cache.Close()
		db.Close()
	})
	return db, cache
}

func performRequest(handler http.Handler, method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestInvalidJWTReturns401(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/protected", middleware.Auth(auth.NewJWTManager("integration-secret-with-more-than-32-bytes", "issuer", "aud", time.Minute)), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodGet, "/protected", bytes.NewBuffer(nil))
	req.Header.Set("Authorization", "Bearer invalid")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		t.Fatalf("expected 401 got %d body=%v", w.Code, body)
	}
}
