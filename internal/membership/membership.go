package membership

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/permission"
	"NeoSoft-Test/internal/response"
)

type Membership struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id"`
	Name      string    `json:"name,omitempty"`
	Email     string    `json:"email,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Service struct {
	db    *pgxpool.Pool
	cache *permission.Service
}

func NewService(db *pgxpool.Pool, cache *permission.Service) *Service {
	return &Service{db: db, cache: cache}
}

type AddRequest struct {
	UserID string `json:"user_id" binding:"required,uuid"`
}
type StatusRequest struct {
	Status string `json:"status" binding:"required,oneof=active inactive"`
}

func (s *Service) Add(ctx context.Context, tenantID, actorID string, req AddRequest) (Membership, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Membership{}, err
	}
	defer tx.Rollback(ctx)
	var existingUserID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, req.UserID).Scan(&existingUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, response.ErrNotFound
	}
	if err != nil {
		return Membership{}, err
	}
	var m Membership
	err = tx.QueryRow(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES ($1,$2)
		RETURNING id::text,tenant_id::text,user_id::text,status,created_at,updated_at`, tenantID, existingUserID).
		Scan(&m.ID, &m.TenantID, &m.UserID, &m.Status, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, response.ErrNotFound
	}
	if isUnique(err) {
		return Membership{}, response.ErrConflict
	}
	if err != nil {
		return Membership{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'membership.created','membership',$3)`, tenantID, actorID, m.ID); err != nil {
		return Membership{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Membership{}, err
	}
	if err := s.cache.InvalidateUser(ctx, tenantID, req.UserID); err != nil {
		return Membership{}, err
	}
	return m, nil
}

func (s *Service) List(ctx context.Context, tenantID string, p response.Pagination, status string) ([]Membership, int64, error) {
	rows, err := s.db.Query(ctx, `
		SELECT tu.id::text,tu.tenant_id::text,tu.user_id::text,u.name,u.email,tu.status,tu.created_at,tu.updated_at,count(*) OVER()
		FROM tenant_users tu JOIN users u ON u.id=tu.user_id
		WHERE tu.tenant_id=$1 AND u.deleted_at IS NULL AND ($2='' OR tu.status=$2)
		ORDER BY tu.created_at DESC LIMIT $3 OFFSET $4`, tenantID, status, p.Limit, response.Offset(p))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Membership
	var total int64
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.ID, &m.TenantID, &m.UserID, &m.Name, &m.Email, &m.Status, &m.CreatedAt, &m.UpdatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

func (s *Service) Status(ctx context.Context, tenantID, actorID, userID, status string) (Membership, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Membership{}, err
	}
	defer tx.Rollback(ctx)
	var existingUserID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, userID).Scan(&existingUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, response.ErrNotFound
	}
	if err != nil {
		return Membership{}, err
	}
	var m Membership
	err = tx.QueryRow(ctx, `UPDATE tenant_users tu SET status=$3,updated_at=NOW()
		WHERE tu.tenant_id=$1 AND tu.user_id=$2
		RETURNING tu.id::text,tu.tenant_id::text,tu.user_id::text,tu.status,tu.created_at,tu.updated_at`, tenantID, userID, status).
		Scan(&m.ID, &m.TenantID, &m.UserID, &m.Status, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, response.ErrNotFound
	}
	if err != nil {
		return Membership{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES ($1,$2,'membership.updated','membership',$3,jsonb_build_object('status',$4))`, tenantID, actorID, m.ID, status); err != nil {
		return Membership{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Membership{}, err
	}
	if err := s.cache.InvalidateUser(ctx, tenantID, userID); err != nil {
		return Membership{}, err
	}
	return m, nil
}

func (s *Service) Remove(ctx context.Context, tenantID, actorID, userID string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var existingUserID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, userID).Scan(&existingUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return response.ErrNotFound
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE tenant_users SET status='inactive',updated_at=NOW() WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return response.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'membership.removed','user',$3)`, tenantID, actorID, userID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.cache.InvalidateUser(ctx, tenantID, userID)
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Add(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req AddRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Add(c.Request.Context(), tenantID, actorID, req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusCreated, "Membership created successfully", out)
}
func (h *Handler) List(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	p := response.ParsePagination(c)
	out, total, err := h.service.List(c.Request.Context(), tenantID, p, c.Query("status"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	p.Total = total
	response.Page(c, "Memberships retrieved successfully", out, p)
}
func (h *Handler) Status(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req StatusRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Status(c.Request.Context(), tenantID, actorID, c.Param("userId"), req.Status)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Membership updated successfully", out)
}
func (h *Handler) Remove(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	if err := h.service.Remove(c.Request.Context(), tenantID, actorID, c.Param("userId")); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Membership removed successfully", gin.H{})
}
