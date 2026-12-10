package middleware

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"NeoSoft-Test/internal/auth"
	"NeoSoft-Test/internal/response"
)

type contextKey string

const (
	claimsKey    contextKey = "claims"
	requestIDKey contextKey = "request_id"
)

func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader("X-Request-ID")
		if id == "" {
			id = auth.NewJTI()
		}
		c.Header("X-Request-ID", id)
		ctx := context.WithValue(c.Request.Context(), requestIDKey, id)
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

func RequirePlatformKey(expected string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if subtle.ConstantTimeCompare([]byte(c.GetHeader("X-Platform-API-Key")), []byte(expected)) != 1 {
			response.Fail(c, response.ErrForbidden)
			c.Abort()
			return
		}
		c.Next()
	}
}

func Auth(verifier *auth.JWTManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		parts := strings.Fields(c.GetHeader("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			response.Fail(c, response.ErrUnauthorized)
			c.Abort()
			return
		}
		claims, err := verifier.ValidateAccessToken(parts[1])
		if err != nil {
			response.Fail(c, response.ErrUnauthorized)
			c.Abort()
			return
		}
		c.Set(string(claimsKey), claims)
		c.Next()
	}
}

func Claims(c *gin.Context) (auth.Claims, bool) {
	value, ok := c.Get(string(claimsKey))
	if !ok {
		return auth.Claims{}, false
	}
	claims, ok := value.(auth.Claims)
	return claims, ok
}

type PermissionChecker interface {
	HasPermission(ctx context.Context, tenantID, userID, permission string) (bool, error)
	ValidateSession(ctx context.Context, tenantID, userID string) error
}

func RequirePermission(checker PermissionChecker, permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, ok := Claims(c)
		if !ok {
			response.Fail(c, response.ErrUnauthorized)
			c.Abort()
			return
		}
		if err := checker.ValidateSession(c.Request.Context(), claims.TenantID, claims.Subject); err != nil {
			response.Fail(c, err)
			c.Abort()
			return
		}
		allowed, err := checker.HasPermission(c.Request.Context(), claims.TenantID, claims.Subject, permission)
		if err != nil {
			response.Fail(c, err)
			c.Abort()
			return
		}
		if !allowed {
			response.Fail(c, response.ErrForbidden)
			c.Abort()
			return
		}
		c.Next()
	}
}

func TenantID(c *gin.Context) (string, bool) {
	claims, ok := Claims(c)
	return claims.TenantID, ok
}

func UserID(c *gin.Context) (string, bool) {
	claims, ok := Claims(c)
	return claims.Subject, ok
}

func NoRoute() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "Resource not found", "error": gin.H{"code": "NOT_FOUND"}})
	}
}
