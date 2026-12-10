package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	redisclient "github.com/redis/go-redis/v9"

	"NeoSoft-Test/internal/audit"
	"NeoSoft-Test/internal/auth"
	"NeoSoft-Test/internal/config"
	"NeoSoft-Test/internal/health"
	"NeoSoft-Test/internal/membership"
	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/permission"
	"NeoSoft-Test/internal/platform/postgres"
	"NeoSoft-Test/internal/platform/redis"
	"NeoSoft-Test/internal/platform/server"
	"NeoSoft-Test/internal/role"
	"NeoSoft-Test/internal/tenant"
	"NeoSoft-Test/internal/user"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("load configuration", "error", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.AppEnv)
	slog.SetDefault(logger)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pg, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		logger.Error("initialize postgres", "error", err)
		os.Exit(1)
	}
	defer pg.Close()

	cache, err := redis.NewClient(ctx, cfg.Redis)
	if err != nil {
		logger.Error("initialize redis", "error", err)
		os.Exit(1)
	}
	defer func() {
		if err := cache.Close(); err != nil {
			logger.Error("close redis", "error", err)
		}
	}()

	if cfg.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.New()
	router.Use(gin.Recovery())
	router.Use(middleware.RequestID())
	router.Use(requestLogger(logger))
	router.NoRoute(middleware.NoRoute())
	health.RegisterRoutes(router, pg, cache)
	audit.RegisterSwagger(router)
	registerAPIRoutes(router, cfg, pg, cache)

	srv := server.New(cfg.HTTP, router)
	go func() {
		logger.Info("http server starting", "addr", cfg.HTTP.Addr, "env", cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server failed", "error", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	logger.Info("shutdown signal received")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
	logger.Info("server stopped")
}

func registerAPIRoutes(router *gin.Engine, cfg config.Config, pg *pgxpool.Pool, cache *redisclient.Client) {
	jwtManager := auth.NewJWTManager(cfg.JWT.Secret, cfg.JWT.Issuer, cfg.JWT.Audience, cfg.JWT.AccessTokenTTL)
	authMW := middleware.Auth(jwtManager)
	permSvc := permission.NewService(pg, cache, cfg.RBAC.PermissionCacheTTL)

	authH := auth.NewHandler(auth.NewService(pg, jwtManager, cfg.JWT.RefreshTokenTTL))
	tenantH := tenant.NewHandler(tenant.NewService(pg))
	userH := user.NewHandler(user.NewService(pg, permSvc))
	memberH := membership.NewHandler(membership.NewService(pg, permSvc))
	roleH := role.NewHandler(role.NewService(pg, permSvc))
	auditH := audit.NewHandler(audit.NewService(pg))

	api := router.Group("/api/v1")
	authH.RegisterRoutes(api, authMW)

	api.POST("/tenants", middleware.RequirePlatformKey(cfg.Bootstrap.PlatformAPIKey), tenantH.Create)

	protected := api.Group("")
	protected.Use(authMW)
	protected.GET("/tenants", middleware.RequirePermission(permSvc, "tenant:read"), tenantH.List)
	protected.GET("/tenants/:id", middleware.RequirePermission(permSvc, "tenant:read"), tenantH.Get)
	protected.PUT("/tenants/:id", middleware.RequirePermission(permSvc, "tenant:update"), tenantH.Update)
	protected.PATCH("/tenants/:id/status", middleware.RequirePermission(permSvc, "tenant:update"), tenantH.Status)

	protected.POST("/users", middleware.RequirePermission(permSvc, "user:create"), userH.Create)
	protected.GET("/users", middleware.RequirePermission(permSvc, "user:read"), userH.List)
	protected.GET("/users/:id", middleware.RequirePermission(permSvc, "user:read"), userH.Get)
	protected.PUT("/users/:id", middleware.RequirePermission(permSvc, "user:update"), userH.Update)
	protected.DELETE("/users/:id", middleware.RequirePermission(permSvc, "user:delete"), userH.Delete)

	protected.POST("/memberships", middleware.RequirePermission(permSvc, "membership:create"), memberH.Add)
	protected.GET("/memberships", middleware.RequirePermission(permSvc, "membership:read"), memberH.List)
	protected.PATCH("/memberships/:userId/status", middleware.RequirePermission(permSvc, "membership:update"), memberH.Status)
	protected.DELETE("/memberships/:userId", middleware.RequirePermission(permSvc, "membership:update"), memberH.Remove)

	protected.POST("/roles", middleware.RequirePermission(permSvc, "role:create"), roleH.Create)
	protected.GET("/roles", middleware.RequirePermission(permSvc, "role:read"), roleH.List)
	protected.GET("/roles/:id", middleware.RequirePermission(permSvc, "role:read"), roleH.Get)
	protected.PUT("/roles/:id", middleware.RequirePermission(permSvc, "role:update"), roleH.Update)
	protected.DELETE("/roles/:id", middleware.RequirePermission(permSvc, "role:delete"), roleH.Delete)
	protected.POST("/roles/:id/permissions", middleware.RequirePermission(permSvc, "permission:assign"), roleH.SetPermissions)
	protected.GET("/roles/:id/permissions", middleware.RequirePermission(permSvc, "role:read"), roleH.RolePermissions)
	protected.POST("/users/:id/roles", middleware.RequirePermission(permSvc, "role:assign"), roleH.AssignUserRole)
	protected.GET("/users/:id/roles", middleware.RequirePermission(permSvc, "role:read"), roleH.UserRoles)
	protected.DELETE("/users/:id/roles/:roleId", middleware.RequirePermission(permSvc, "role:assign"), roleH.RemoveUserRole)

	protected.GET("/audit-logs", middleware.RequirePermission(permSvc, "audit:read"), auditH.List)
}

func newLogger(env string) *slog.Logger {
	level := slog.LevelInfo
	if env == "development" {
		return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}

func requestLogger(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		logger.Info("http request",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"latency", time.Since(start).String(),
			"client_ip", c.ClientIP(),
		)
	}
}
