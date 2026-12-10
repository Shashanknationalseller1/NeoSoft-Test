package role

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

type Role struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Permission struct {
	ID       string `json:"id"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Code     string `json:"code"`
}

type Service struct {
	db    *pgxpool.Pool
	cache *permission.Service
}

func NewService(db *pgxpool.Pool, cache *permission.Service) *Service {
	return &Service{db: db, cache: cache}
}

type SaveRequest struct {
	Name        string `json:"name" binding:"required,min=2,max=100"`
	Description string `json:"description" binding:"max=500"`
}
type PermissionRequest struct {
	PermissionIDs []string `json:"permission_ids" binding:"required,min=1"`
}
type AssignRoleRequest struct {
	RoleID string `json:"role_id" binding:"required,uuid"`
}

func (s *Service) Create(ctx context.Context, tenantID, actorID string, req SaveRequest) (Role, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Role{}, err
	}
	defer tx.Rollback(ctx)
	var r Role
	err = tx.QueryRow(ctx, `INSERT INTO roles(tenant_id,name,description) VALUES ($1,$2,$3) RETURNING id::text,tenant_id::text,name,description,created_at,updated_at`, tenantID, req.Name, req.Description).
		Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt, &r.UpdatedAt)
	if isUnique(err) {
		return Role{}, response.ErrConflict
	}
	if err != nil {
		return Role{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.created','role',$3)`, tenantID, actorID, r.ID); err != nil {
		return Role{}, err
	}
	return r, tx.Commit(ctx)
}

func (s *Service) List(ctx context.Context, tenantID string, p response.Pagination) ([]Role, int64, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text,tenant_id::text,name,description,created_at,updated_at,count(*) OVER() FROM roles WHERE tenant_id=$1 ORDER BY name LIMIT $2 OFFSET $3`, tenantID, p.Limit, response.Offset(p))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Role
	var total int64
	for rows.Next() {
		var r Role
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt, &r.UpdatedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Service) Get(ctx context.Context, tenantID, id string) (Role, error) {
	var r Role
	err := s.db.QueryRow(ctx, `SELECT id::text,tenant_id::text,name,description,created_at,updated_at FROM roles WHERE tenant_id=$1 AND id=$2`, tenantID, id).
		Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, response.ErrNotFound
	}
	return r, err
}

func (s *Service) Update(ctx context.Context, tenantID, actorID, id string, req SaveRequest) (Role, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Role{}, err
	}
	defer tx.Rollback(ctx)
	var r Role
	err = tx.QueryRow(ctx, `UPDATE roles SET name=$3,description=$4,updated_at=NOW() WHERE tenant_id=$1 AND id=$2 RETURNING id::text,tenant_id::text,name,description,created_at,updated_at`, tenantID, id, req.Name, req.Description).
		Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, response.ErrNotFound
	}
	if isUnique(err) {
		return Role{}, response.ErrConflict
	}
	if err != nil {
		return Role{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.updated','role',$3)`, tenantID, actorID, id); err != nil {
		return Role{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Role{}, err
	}
	if err := s.cache.InvalidateTenant(ctx, tenantID); err != nil {
		return Role{}, err
	}
	return r, nil
}

func (s *Service) Delete(ctx context.Context, tenantID, actorID, id string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM roles WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return response.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.deleted','role',$3)`, tenantID, actorID, id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.cache.InvalidateTenant(ctx, tenantID)
}

func (s *Service) SetPermissions(ctx context.Context, tenantID, actorID, roleID string, permissionIDs []string) ([]Permission, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2)`, tenantID, roleID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, response.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM role_permissions WHERE role_id=$1`, roleID); err != nil {
		return nil, err
	}
	for _, id := range permissionIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO role_permissions(role_id,permission_id) VALUES ($1,$2)`, roleID, id); err != nil {
			return nil, response.ErrInvalidInput
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.permissions_set','role',$3)`, tenantID, actorID, roleID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if err := s.cache.InvalidateTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	return s.RolePermissions(ctx, tenantID, roleID)
}

func (s *Service) RolePermissions(ctx context.Context, tenantID, roleID string) ([]Permission, error) {
	rows, err := s.db.Query(ctx, `SELECT p.id::text,p.resource,p.action,p.resource||':'||p.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id JOIN permissions p ON p.id=rp.permission_id WHERE r.tenant_id=$1 AND r.id=$2 ORDER BY p.resource,p.action`, tenantID, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Resource, &p.Action, &p.Code); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		var exists bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2)`, tenantID, roleID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, response.ErrNotFound
		}
	}
	return out, rows.Err()
}

func (s *Service) AssignUserRole(ctx context.Context, tenantID, actorID, userID, roleID string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var existingUserID string
	err = tx.QueryRow(ctx, `SELECT u.id::text
		FROM users u
		JOIN tenant_users tu ON tu.user_id=u.id
		WHERE tu.tenant_id=$1 AND tu.user_id=$2 AND tu.status='active'
		  AND u.status='active' AND u.deleted_at IS NULL
		FOR UPDATE OF u`, tenantID, userID).Scan(&existingUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return response.ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, tenantID, userID, roleID); err != nil {
		if isForeignKey(err) {
			return response.ErrNotFound
		}
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.assigned','user',$3)`, tenantID, actorID, userID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.cache.InvalidateUser(ctx, tenantID, userID)
}

func (s *Service) UserRoles(ctx context.Context, tenantID, userID string) ([]Role, error) {
	var exists bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM tenant_users tu
		JOIN users u ON u.id=tu.user_id
		WHERE tu.tenant_id=$1 AND tu.user_id=$2 AND u.deleted_at IS NULL
	)`, tenantID, userID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, response.ErrNotFound
	}
	rows, err := s.db.Query(ctx, `SELECT r.id::text,r.tenant_id::text,r.name,r.description,r.created_at,r.updated_at FROM roles r JOIN user_roles ur ON ur.role_id=r.id AND ur.tenant_id=r.tenant_id WHERE ur.tenant_id=$1 AND ur.user_id=$2 ORDER BY r.name`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var r Role
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) RemoveUserRole(ctx context.Context, tenantID, actorID, userID, roleID string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2 AND role_id=$3`, tenantID, userID, roleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return response.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'role.removed','user',$3)`, tenantID, actorID, userID); err != nil {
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

func isForeignKey(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Create(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req SaveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Create(c.Request.Context(), tenantID, actorID, req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusCreated, "Role created successfully", out)
}
func (h *Handler) List(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	p := response.ParsePagination(c)
	out, total, err := h.service.List(c.Request.Context(), tenantID, p)
	if err != nil {
		response.Fail(c, err)
		return
	}
	p.Total = total
	response.Page(c, "Roles retrieved successfully", out, p)
}
func (h *Handler) Get(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	out, err := h.service.Get(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role retrieved successfully", out)
}
func (h *Handler) Update(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req SaveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.Update(c.Request.Context(), tenantID, actorID, c.Param("id"), req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role updated successfully", out)
}
func (h *Handler) Delete(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	if err := h.service.Delete(c.Request.Context(), tenantID, actorID, c.Param("id")); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role deleted successfully", gin.H{})
}
func (h *Handler) SetPermissions(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req PermissionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	out, err := h.service.SetPermissions(c.Request.Context(), tenantID, actorID, c.Param("id"), req.PermissionIDs)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role permissions updated successfully", out)
}
func (h *Handler) RolePermissions(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	out, err := h.service.RolePermissions(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role permissions retrieved successfully", out)
}
func (h *Handler) AssignUserRole(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	var req AssignRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, response.ErrInvalidInput)
		return
	}
	if err := h.service.AssignUserRole(c.Request.Context(), tenantID, actorID, c.Param("id"), req.RoleID); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusCreated, "Role assigned successfully", gin.H{})
}
func (h *Handler) UserRoles(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	out, err := h.service.UserRoles(c.Request.Context(), tenantID, c.Param("id"))
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "User roles retrieved successfully", out)
}
func (h *Handler) RemoveUserRole(c *gin.Context) {
	tenantID, _ := middleware.TenantID(c)
	actorID, _ := middleware.UserID(c)
	if err := h.service.RemoveUserRole(c.Request.Context(), tenantID, actorID, c.Param("id"), c.Param("roleId")); err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, http.StatusOK, "Role removed successfully", gin.H{})
}
