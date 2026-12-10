package response

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

var (
	ErrBadRequest   = errors.New("bad request")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("conflict")
	ErrInactive     = errors.New("inactive")
	ErrInvalidInput = errors.New("invalid input")
)

type Error struct {
	Code string `json:"code"`
}

type Envelope struct {
	Success    bool        `json:"success"`
	Message    string      `json:"message"`
	Data       any         `json:"data,omitempty"`
	Pagination *Pagination `json:"pagination,omitempty"`
	Error      *Error      `json:"error,omitempty"`
}

type Pagination struct {
	Page       int   `json:"page"`
	Limit      int   `json:"limit"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"total_pages"`
}

func OK(c *gin.Context, status int, message string, data any) {
	c.JSON(status, Envelope{Success: true, Message: message, Data: data})
}

func Page(c *gin.Context, message string, data any, p Pagination) {
	if p.Limit > 0 {
		p.TotalPages = int(math.Ceil(float64(p.Total) / float64(p.Limit)))
	}
	c.JSON(http.StatusOK, Envelope{Success: true, Message: message, Data: data, Pagination: &p})
}

func Fail(c *gin.Context, err error) {
	status, code, msg := Classify(err)
	c.JSON(status, Envelope{Success: false, Message: msg, Error: &Error{Code: code}})
}

func Classify(err error) (int, string, string) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized, "UNAUTHORIZED", "Missing or invalid authentication"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "FORBIDDEN", "Insufficient permissions"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "NOT_FOUND", "Resource not found"
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, "CONFLICT", "Request conflicts with existing resource state"
	case errors.Is(err, ErrInactive):
		return http.StatusForbidden, "INACTIVE", "Tenant or membership is inactive"
	case errors.Is(err, ErrBadRequest), errors.Is(err, ErrInvalidInput):
		return http.StatusBadRequest, "BAD_REQUEST", "Invalid request"
	default:
		return http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error"
	}
}

func ParsePagination(c *gin.Context) Pagination {
	page := parseInt(c.Query("page"), 1)
	limit := parseInt(c.Query("limit"), 20)
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	return Pagination{Page: page, Limit: limit}
}

func Offset(p Pagination) int {
	return (p.Page - 1) * p.Limit
}

func Sort(input string, allowed map[string]string, fallback string) string {
	value := strings.TrimSpace(input)
	desc := false
	if strings.HasPrefix(value, "-") {
		desc = true
		value = strings.TrimPrefix(value, "-")
	}
	col, ok := allowed[value]
	if !ok {
		col = fallback
	}
	if desc {
		return col + " DESC"
	}
	return col + " ASC"
}

func parseInt(value string, fallback int) int {
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return n
}
