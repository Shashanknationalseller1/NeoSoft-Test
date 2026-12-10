package tenant

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"NeoSoft-Test/internal/auth"
	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/response"
)

type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Service struct {
	db *pgxpool.Pool
}

func NewService(db *pgxpool.Pool) *Service {
	return &Service{db: db}
}

type CreateRequest struct {
	Name         string               `json:"name" binding:"required,min=2,max=150"`
	Code         string               `json:"code" binding:"required,min=2,max=50"`
	InitialAdmin *InitialAdminRequest `json:"initial_admin" binding:"required"`
}

type InitialAdminRequest struct {
	Name     string `json:"name" binding:"required,min=2,max=150"`
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=8,max=72"`
}

type UpdateRequest struct {
	Name string `json:"name" binding:"required,min=2,max=150"`
	Code string `json:"code" binding:"required,min=2,max=50"`
}

type StatusRequest struct {
	Status string `json:"status" binding:"required,oneof=active suspended"`
}

func (s *Service) Create(ctx context.Context, req CreateRequest, actorID *string) (Tenant, error) {
	code := normalize(req.Code)
	if code == "" {
		return Tenant{}, response.ErrInvalidInput
	}
	if req.InitialAdmin == nil {
		return Tenant{}, response.ErrInvalidInput
	}
	passwordHash, err := auth.HashPassword(req.InitialAdmin.Password)
	if err != nil {
		return Tenant{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Tenant{}, err
	}
	defer tx.Rollback(ctx)

	var t Tenant
	err = tx.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES ($1,$2) RETURNING id::text,name,code,status,created_at,updated_at`, req.Name, code).
		Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	if isUnique(err) {
		return Tenant{}, response.ErrConflict
	}
	if err != nil {
		return Tenant{}, err
	}
	var userID, roleID string
	err = tx.QueryRow(ctx, `INSERT INTO users(name,email,password_hash) VALUES ($1,lower($2),$3) RETURNING id::text`, req.InitialAdmin.Name, req.InitialAdmin.Email, passwordHash).Scan(&userID)
	if isUnique(err) {
		return Tenant{}, response.ErrConflict
	}
	if err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES ($1,$2)`, t.ID, userID); err != nil {
		return Tenant{}, err
	}
	if err := tx.QueryRow(ctx, `INSERT INTO roles(tenant_id,name,description) VALUES ($1,'Admin','Tenant administrator') RETURNING id::text`, t.ID).Scan(&roleID); err != nil {
		return Tenant{}, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO role_permissions(role_id,permission_id) SELECT $1,id FROM permissions`, roleID)
	if err != nil {
		return Tenant{}, err
	}
	if tag.RowsAffected() == 0 {
		return Tenant{}, errors.New("no permissions are configured")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES ($1,$2,$3)`, t.ID, userID, roleID); err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES ($1,$2,'tenant.created','tenant',$1,jsonb_build_object('code',$3,'actor_type','platform_api_key'))`, t.ID, actorID, t.Code); err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id) VALUES ($1,'user.created','user',$2)`, t.ID, userID); err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id) VALUES ($1,'role.created','role',$2)`, t.ID, roleID); err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id) VALUES ($1,'role.assigned','user',$2)`, t.ID, userID); err != nil {
		return Tenant{}, err
	}
	return t, tx.Commit(ctx)
}

func (s *Service) List(ctx context.Context, tenantID string, p response.Pagination, q, status, sort string) ([]Tenant, int64, error) {
	order := response.Sort(sort, map[string]string{"name": "name", "code": "code", "created_at": "created_at"}, "created_at")
	rows, err := s.db.Query(ctx, `
		SELECT id::text,name,code,status,created_at,updated_at,count(*) OVER()
		FROM tenants
		WHERE id=$1 AND ($2='' OR name ILIKE '%'||$2||'%' OR code ILIKE '%'||$2||'%')
		  AND ($3='' OR status=$3)
		ORDER BY `+order+` LIMIT $4 OFFSET $5`, tenantID, q, status, p.Limit, response.Offset(p))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Tenant
	var total int64
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

func (s *Service) Get(ctx context.Context, tenantID, id string) (Tenant, error) {
	var t Tenant
	err := s.db.QueryRow(ctx, `SELECT id::text,name,code,status,created_at,updated_at FROM tenants WHERE id=$1 AND id=$2`, tenantID, id).
		Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, response.ErrNotFound
	}
	return t, err
}

func (s *Service) Update(ctx context.Context, tenantID, actorID, id string, req UpdateRequest) (Tenant, error) {
	code := normalize(req.Code)
	if code == "" {
		return Tenant{}, response.ErrInvalidInput
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Tenant{}, err
	}
	defer tx.Rollback(ctx)
	var t Tenant
	err = tx.QueryRow(ctx, `UPDATE tenants SET name=$3,code=$4,updated_at=NOW() WHERE id=$1 AND id=$2 RETURNING id::text,name,code,status,created_at,updated_at`, tenantID, id, req.Name, code).
		Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, response.ErrNotFound
	}
	if isUnique(err) {
		return Tenant{}, response.ErrConflict
	}
	if err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'tenant.updated','tenant',$1)`, tenantID, actorID); err != nil {
		return Tenant{}, err
	}
	return t, tx.Commit(ctx)
}

func (s *Service) Status(ctx context.Context, tenantID, actorID, id, status string) (Tenant, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Tenant{}, err
	}
	defer tx.Rollback(ctx)
	var t Tenant
	err = tx.QueryRow(ctx, `UPDATE tenants SET status=$3,updated_at=NOW() WHERE id=$1 AND id=$2 RETURNING id::text,name,code,status,created_at,updated_at`, tenantID, id, status).
		Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, response.ErrNotFound
	}
	if err != nil {
		return Tenant{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES ($1,$2,'tenant.status_changed','tenant',$1,jsonb_build_object('status',$3))`, tenantID, actorID, status); err != nil {
		return Tenant{}, err
	}
	return t, tx.Commit(ctx)
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Create(c *gin.Context) {
	var req CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Create(c.Request.Context(), req, nil)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusCreated, "Tenant created successfully", out)
}

func (h *Handler) List(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	p := response.ParsePagination(c)
	out, total, err := h.service.List(c.Request.Context(), tenantID, p, c.Query("q"), c.Query("status"), c.Query("sort"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	p.Total = total
	response.Page(c, "Tenants retrieved successfully", out, p)
}

func (h *Handler) Get(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	out, err := h.service.Get(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Tenant retrieved successfully", out)
}

func (h *Handler) Update(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req UpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Update(c.Request.Context(), tenantID, actorID, c.Param("id"), req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Tenant updated successfully", out)
}

func (h *Handler) Status(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req StatusRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Status(c.Request.Context(), tenantID, actorID, c.Param("id"), req.Status)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Tenant status updated successfully", out)
}

func normalize(code string) string {
	return strings.ToLower(strings.TrimSpace(code))
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
