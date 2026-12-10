package audit

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/response"
)

type Log struct {
	ID         string         `json:"id"`
	TenantID   *string        `json:"tenant_id,omitempty"`
	ActorID    *string        `json:"actor_id,omitempty"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   *string        `json:"target_id,omitempty"`
	Metadata   map[string]any `json:"metadata"`
	CreatedAt  time.Time      `json:"created_at"`
}

type Service struct{ db *pgxpool.Pool }

func NewService(db *pgxpool.Pool) *Service { return &Service{db: db} }

func (s *Service) List(ctx context.Context, tenantID string, p response.Pagination, action, actorID, from, to string) ([]Log, int64, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id::text,tenant_id::text,actor_id::text,action,target_type,target_id::text,metadata,created_at,count(*) OVER()
		FROM audit_logs
		WHERE tenant_id=$1
		  AND ($2='' OR action=$2)
		  AND ($3='' OR actor_id::text=$3)
		  AND ($4='' OR created_at >= $4::timestamptz)
		  AND ($5='' OR created_at <= $5::timestamptz)
		ORDER BY created_at DESC LIMIT $6 OFFSET $7`, tenantID, action, actorID, from, to, p.Limit, response.Offset(p))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Log
	var total int64
	for rows.Next() {
		var l Log
		if err := rows.Scan(&l.ID, &l.TenantID, &l.ActorID, &l.Action, &l.TargetType, &l.TargetID, &l.Metadata, &l.CreatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, l)
	}
	return out, total, rows.Err()
}

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) List(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	p := response.ParsePagination(c)
	out, total, err := h.service.List(c.Request.Context(), tenantID, p, c.Query("action"), c.Query("actor_id"), c.Query("from"), c.Query("to"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	p.Total = total
	response.Page(c, "Audit logs retrieved successfully", out, p)
}

func RegisterSwagger(r *gin.Engine) {
	r.GET("/swagger/openapi.yaml", func(c *gin.Context) {
		c.File("docs/openapi.yaml")
	})
	r.GET("/swagger", func(c *gin.Context) {
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(`<!doctype html><html><head><title>Swagger UI</title><link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:'/swagger/openapi.yaml',dom_id:'#swagger-ui'});</script></body></html>`))
	})
}
