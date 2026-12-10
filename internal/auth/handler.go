package auth

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"NeoSoft-Test/internal/response"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) RegisterRoutes(rg *gin.RouterGroup, authMW gin.HandlerFunc) {
	rg.POST("/auth/login", h.Login)
	rg.POST("/auth/refresh", h.Refresh)
	rg.POST("/auth/logout", h.Logout)
	rg.GET("/auth/me", authMW, h.Me)
}

type loginRequest struct {
	Email      string `json:"email" binding:"required,email"`
	Password   string `json:"password" binding:"required"`
	TenantCode string `json:"tenant_code" binding:"required"`
}

func (h *Handler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Login(c.Request.Context(), req.Email, req.Password, req.TenantCode)
	if errors.Is(err, ErrAuth) {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Login successful", out)
}

type tokenRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

func (h *Handler) Refresh(c *gin.Context) {
	var req tokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Refresh(c.Request.Context(), req.RefreshToken)
	if errors.Is(err, ErrAuth) {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Token refreshed successfully", out)
}

func (h *Handler) Logout(c *gin.Context) {
	var req tokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	if err := h.service.Logout(c.Request.Context(), req.RefreshToken); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Logout successful", gin.H{})
}

func (h *Handler) Me(c *gin.Context) {
	value, ok := c.Get("claims")
	if !ok {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	claims, ok := value.(Claims)
	if !ok {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	out, err := h.service.Me(c.Request.Context(), claims.Subject, claims.TenantID)
	if errors.Is(err, ErrAuth) {
		response.Fail(c, response.ErrUnauthorized)
		return
	}
	if errors.Is(err, ErrInactive) {
		response.Fail(c, response.ErrInactive)
		return
	}
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Profile retrieved successfully", out)
}
