package config

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"NeoSoft-Test/internal/platform/postgres"
	redisplatform "NeoSoft-Test/internal/platform/redis"
	"NeoSoft-Test/internal/platform/server"
)

type Config struct {
	AppEnv    string
	AppName   string
	HTTP      server.Config
	Database  postgres.Config
	Redis     redisplatform.Config
	JWT       JWTConfig
	RBAC      RBACConfig
	Bootstrap BootstrapConfig
}

type JWTConfig struct {
	Secret          string
	Issuer          string
	Audience        string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

type RBACConfig struct {
	PermissionCacheTTL time.Duration
}

type BootstrapConfig struct {
	PlatformAPIKey string
}

func Load() (Config, error) {
	var cfg Config
	cfg.AppEnv = getEnv("APP_ENV", "development")
	cfg.AppName = getEnv("APP_NAME", "multi-tenant-user-management")
	if cfg.AppEnv == "production" {
		if os.Getenv("JWT_SECRET") == "" {
			return Config{}, fmt.Errorf("JWT_SECRET is required in production")
		}
		if os.Getenv("PLATFORM_API_KEY") == "" {
			return Config{}, fmt.Errorf("PLATFORM_API_KEY is required in production")
		}
		if len(os.Getenv("PLATFORM_API_KEY")) < 32 {
			return Config{}, fmt.Errorf("PLATFORM_API_KEY must be at least 32 characters in production")
		}
	}

	cfg.HTTP = server.Config{
		Addr:            getEnv("HTTP_ADDR", ":8080"),
		ReadTimeout:     getDuration("HTTP_READ_TIMEOUT", 5*time.Second),
		WriteTimeout:    getDuration("HTTP_WRITE_TIMEOUT", 10*time.Second),
		IdleTimeout:     getDuration("HTTP_IDLE_TIMEOUT", 60*time.Second),
		ShutdownTimeout: getDuration("SHUTDOWN_TIMEOUT", 10*time.Second),
	}

	cfg.Database = postgres.Config{
		URL:             os.Getenv("DATABASE_URL"),
		MaxConns:        int32(getInt("DB_MAX_CONNS", 20)),
		MinConns:        int32(getInt("DB_MIN_CONNS", 2)),
		MaxConnLifetime: getDuration("DB_MAX_CONN_LIFETIME", time.Hour),
		MaxConnIdleTime: getDuration("DB_MAX_CONN_IDLE_TIME", 30*time.Minute),
		HealthCheck:     getDuration("DB_HEALTH_CHECK_PERIOD", time.Minute),
	}
	if cfg.Database.URL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.Database.MaxConns < 1 || cfg.Database.MinConns < 0 || cfg.Database.MinConns > cfg.Database.MaxConns {
		return Config{}, fmt.Errorf("invalid database pool limits: require 0 <= DB_MIN_CONNS <= DB_MAX_CONNS and DB_MAX_CONNS >= 1")
	}

	cfg.Redis = redisplatform.Config{
		Addr:         getEnv("REDIS_ADDR", "localhost:6379"),
		Password:     os.Getenv("REDIS_PASSWORD"),
		DB:           getInt("REDIS_DB", 0),
		DialTimeout:  getDuration("REDIS_DIAL_TIMEOUT", 3*time.Second),
		ReadTimeout:  getDuration("REDIS_READ_TIMEOUT", 2*time.Second),
		WriteTimeout: getDuration("REDIS_WRITE_TIMEOUT", 2*time.Second),
	}
	cfg.JWT = JWTConfig{
		Secret:          getEnv("JWT_SECRET", "dev-only-change-me-minimum-32-characters"),
		Issuer:          getEnv("JWT_ISSUER", cfg.AppName),
		Audience:        getEnv("JWT_AUDIENCE", "multi-tenant-api"),
		AccessTokenTTL:  getDuration("JWT_ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL: getDuration("JWT_REFRESH_TOKEN_TTL", 168*time.Hour),
	}
	if len(cfg.JWT.Secret) < 32 {
		return Config{}, fmt.Errorf("JWT_SECRET must be at least 32 characters")
	}
	cfg.RBAC = RBACConfig{
		PermissionCacheTTL: getDuration("RBAC_PERMISSION_CACHE_TTL", 2*time.Minute),
	}
	cfg.Bootstrap = BootstrapConfig{
		PlatformAPIKey: getEnv("PLATFORM_API_KEY", "dev-platform-key"),
	}
	return cfg, nil
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func getInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}
