package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"NeoSoft-Test/internal/auth"
)

func TestAuthAcceptsCaseInsensitiveBearerScheme(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := auth.NewJWTManager("test-secret-with-more-than-32-characters", "issuer", "audience", time.Minute)
	token, _, err := manager.GenerateAccessToken("user-id", "tenant-id")
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}

	router := gin.New()
	router.GET("/protected", Auth(manager), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "bearer "+token)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d: %s", http.StatusNoContent, recorder.Code, recorder.Body.String())
	}
}
