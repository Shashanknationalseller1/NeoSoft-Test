package user

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"NeoSoft-Test/internal/auth"
	"NeoSoft-Test/internal/middleware"
	"NeoSoft-Test/internal/permission"
	"NeoSoft-Test/internal/response"
)

type User struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Email     string     `json:"email"`
	Status    string     `json:"status"`
	DeletedAt *time.Time `json:"deleted_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type Service struct {
	db    *pgxpool.Pool
	cache *permission.Service
}

func NewService(db *pgxpool.Pool, cache *permission.Service) *Service {
	return &Service{db: db, cache: cache}
}

type CreateRequest struct {
	Name     string `json:"name" binding:"required,min=2,max=150"`
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=8,max=72"`
}

type UpdateRequest struct {
	Name   string `json:"name" binding:"required,min=2,max=150"`
	Status string `json:"status" binding:"required,oneof=active inactive"`
}

func (s *Service) Create(ctx context.Context, tenantID, actorID string, req CreateRequest) (User, error) {
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		return User{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback(ctx)
	var u User
	err = tx.QueryRow(ctx, `INSERT INTO users(name,email,password_hash) VALUES ($1,lower($2),$3) RETURNING id::text,name,email,status,deleted_at,created_at,updated_at`, req.Name, req.Email, hash).
		Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.DeletedAt, &u.CreatedAt, &u.UpdatedAt)
	if isUnique(err) {
		return User{}, response.ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES ($1,$2)`, tenantID, u.ID); err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'user.created','user',$3)`, tenantID, actorID, u.ID); err != nil {
		return User{}, err
	}
	return u, tx.Commit(ctx)
}

func (s *Service) List(ctx context.Context, tenantID string, p response.Pagination, q, status, sort string) ([]User, int64, error) {
	order := response.Sort(sort, map[string]string{"name": "u.name", "email": "u.email", "created_at": "u.created_at"}, "u.created_at")
	rows, err := s.db.Query(ctx, `
		SELECT u.id::text,u.name,u.email,u.status,u.deleted_at,u.created_at,u.updated_at,count(*) OVER()
		FROM users u JOIN tenant_users tu ON tu.user_id=u.id
		WHERE tu.tenant_id=$1 AND u.deleted_at IS NULL
		  AND ($2='' OR u.name ILIKE '%'||$2||'%' OR u.email ILIKE '%'||$2||'%')
		  AND ($3='' OR u.status=$3)
		ORDER BY `+order+` LIMIT $4 OFFSET $5`, tenantID, q, status, p.Limit, response.Offset(p))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []User
	var total int64
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.DeletedAt, &u.CreatedAt, &u.UpdatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func (s *Service) Get(ctx context.Context, tenantID, id string) (User, error) {
	var u User
	err := s.db.QueryRow(ctx, `SELECT u.id::text,u.name,u.email,u.status,u.deleted_at,u.created_at,u.updated_at FROM users u JOIN tenant_users tu ON tu.user_id=u.id WHERE tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL`, tenantID, id).
		Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.DeletedAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, response.ErrNotFound
	}
	return u, err
}

func (s *Service) Update(ctx context.Context, tenantID, actorID, id string, req UpdateRequest) (User, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback(ctx)
	var existingUserID string
	err = tx.QueryRow(ctx, `SELECT u.id::text FROM users u
		JOIN tenant_users tu ON tu.user_id=u.id
		WHERE tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL
		FOR UPDATE OF u`, tenantID, id).Scan(&existingUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, response.ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	var otherActiveMemberships int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_users WHERE user_id=$1 AND tenant_id<>$2 AND status='active'`, id, tenantID).Scan(&otherActiveMemberships); err != nil {
		return User{}, err
	}
	if otherActiveMemberships > 0 {
		return User{}, response.ErrConflict
	}
	var u User
	err = tx.QueryRow(ctx, `UPDATE users u SET name=$3,status=$4,updated_at=NOW() FROM tenant_users tu WHERE tu.user_id=u.id AND tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL RETURNING u.id::text,u.name,u.email,u.status,u.deleted_at,u.created_at,u.updated_at`, tenantID, id, req.Name, req.Status).
		Scan(&u.ID, &u.Name, &u.Email, &u.Status, &u.DeletedAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, response.ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'user.updated','user',$3)`, tenantID, actorID, id); err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	if err := s.cache.InvalidateUser(ctx, tenantID, id); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Service) Delete(ctx context.Context, tenantID, actorID, id string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var userID string
	err = tx.QueryRow(ctx, `SELECT u.id::text FROM users u
		JOIN tenant_users tu ON tu.user_id=u.id
		WHERE tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL
		FOR UPDATE OF u`, tenantID, id).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return response.ErrNotFound
	}
	if err != nil {
		return err
	}
	var otherActiveMemberships int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_users WHERE user_id=$1 AND tenant_id<>$2 AND status='active'`, id, tenantID).Scan(&otherActiveMemberships); err != nil {
		return err
	}
	if otherActiveMemberships > 0 {
		return response.ErrConflict
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET deleted_at=NOW(),updated_at=NOW() WHERE id=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return response.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'user.deleted','user',$3)`, tenantID, actorID, id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.cache.InvalidateUser(ctx, tenantID, id)
}

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Create(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Create(c.Request.Context(), tenantID, actorID, req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusCreated, "User created successfully", out)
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
	response.Page(c, "Users retrieved successfully", out, p)
}
func (h *Handler) Get(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	out, err := h.service.Get(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "User retrieved successfully", out)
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
	response.OK(c, http.StatusOK, "User updated successfully", out)
}
func (h *Handler) Delete(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	if err := h.service.Delete(c.Request.Context(), tenantID, actorID, c.Param("id")); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "User deleted successfully", gin.H{})
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
