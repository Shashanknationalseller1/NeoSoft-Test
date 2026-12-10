package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	db         *pgxpool.Pool
	jwt        *JWTManager
	refreshTTL time.Duration
}

type User struct {
	ID           string
	Name         string
	Email        string
	PasswordHash string
	Status       string
}

type Tenant struct {
	ID     string
	Code   string
	Status string
}

type Session struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

type Me struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles"`
}

func NewService(db *pgxpool.Pool, jwt *JWTManager, refreshTTL time.Duration) *Service {
	return &Service{db: db, jwt: jwt, refreshTTL: refreshTTL}
}

func (s *Service) Login(ctx context.Context, email, password, tenantCode string) (Session, error) {
	user, err := s.userByEmail(ctx, email)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Session{}, err
	}
	if errors.Is(err, pgx.ErrNoRows) || user.Status != "active" || !VerifyPassword(user.PasswordHash, password) {
		if err := s.audit(ctx, nil, nil, "auth.login_failed", "user", nil, map[string]any{"email": email, "tenant_code": tenantCode}); err != nil {
			return Session{}, fmt.Errorf("record failed login: %w", err)
		}
		return Session{}, fmt.Errorf("%w: invalid credentials", ErrAuth)
	}
	tenant, err := s.tenantByCode(ctx, tenantCode)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Session{}, err
	}
	if errors.Is(err, pgx.ErrNoRows) || tenant.Status != "active" {
		if err := s.audit(ctx, nil, &user.ID, "auth.login_failed", "tenant", nil, map[string]any{"tenant_code": tenantCode}); err != nil {
			return Session{}, fmt.Errorf("record failed login: %w", err)
		}
		return Session{}, fmt.Errorf("%w: invalid tenant", ErrAuth)
	}
	active, err := s.activeMembership(ctx, tenant.ID, user.ID)
	if err != nil {
		return Session{}, err
	}
	if !active {
		if err := s.audit(ctx, &tenant.ID, &user.ID, "auth.login_failed", "membership", &user.ID, nil); err != nil {
			return Session{}, fmt.Errorf("record failed login: %w", err)
		}
		return Session{}, fmt.Errorf("%w: inactive membership", ErrAuth)
	}
	session, err := s.issue(ctx, user.ID, tenant.ID)
	if err != nil {
		return Session{}, err
	}
	return session, nil
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (Session, error) {
	hash := hashToken(refreshToken)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Session{}, err
	}
	defer tx.Rollback(ctx)

	var id, userID, tenantID string
	var expiresAt time.Time
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT id::text,user_id::text,tenant_id::text,expires_at,revoked_at FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE`, hash).
		Scan(&id, &userID, &tenantID, &expiresAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrAuth
	}
	if err != nil {
		return Session{}, err
	}
	if revokedAt != nil {
		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=COALESCE(revoked_at,NOW()) WHERE user_id=$1 AND tenant_id=$2 AND revoked_at IS NULL`, userID, tenantID); err != nil {
			return Session{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Session{}, err
		}
		return Session{}, ErrAuth
	}
	if time.Now().After(expiresAt) {
		return Session{}, ErrAuth
	}
	var active bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM tenants t
			JOIN tenant_users tu ON tu.tenant_id=t.id
			JOIN users u ON u.id=tu.user_id
			WHERE t.id=$1 AND u.id=$2 AND t.status='active' AND tu.status='active' AND u.status='active' AND u.deleted_at IS NULL
		)`, tenantID, userID).Scan(&active); err != nil {
		return Session{}, err
	}
	if !active {
		return Session{}, ErrAuth
	}
	if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=NOW() WHERE id=$1`, id); err != nil {
		return Session{}, err
	}
	access, _, err := s.jwt.GenerateAccessToken(userID, tenantID)
	if err != nil {
		return Session{}, err
	}
	refresh, err := NewRefreshToken()
	if err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens(user_id,tenant_id,token_hash,expires_at) VALUES ($1,$2,$3,$4)`, userID, tenantID, hashToken(refresh), time.Now().Add(s.refreshTTL)); err != nil {
		return Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, err
	}
	return Session{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", ExpiresIn: int64(s.jwt.ttl.Seconds())}, nil
}

func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	_, err := s.db.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=NOW() WHERE token_hash=$1 AND revoked_at IS NULL`, hashToken(refreshToken))
	return err
}

func (s *Service) Me(ctx context.Context, userID, tenantID string) (Me, error) {
	var out Me
	var userStatus, membershipStatus, tenantStatus string
	err := s.db.QueryRow(ctx, `SELECT u.id::text,u.name,u.email,$2::text,u.status,tu.status,t.status
		FROM users u
		JOIN tenant_users tu ON tu.user_id=u.id AND tu.tenant_id=$2
		JOIN tenants t ON t.id=tu.tenant_id
		WHERE u.id=$1 AND u.deleted_at IS NULL`, userID, tenantID).
		Scan(&out.ID, &out.Name, &out.Email, &out.TenantID, &userStatus, &membershipStatus, &tenantStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Me{}, ErrAuth
	}
	if err != nil {
		return Me{}, err
	}
	if userStatus != "active" || membershipStatus != "active" || tenantStatus != "active" {
		return Me{}, ErrInactive
	}
	rows, err := s.db.Query(ctx, `SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id AND ur.tenant_id=r.tenant_id WHERE ur.user_id=$1 AND ur.tenant_id=$2 ORDER BY r.name`, userID, tenantID)
	if err != nil {
		return Me{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return Me{}, err
		}
		out.Roles = append(out.Roles, role)
	}
	return out, rows.Err()
}

func (s *Service) issue(ctx context.Context, userID, tenantID string) (Session, error) {
	access, _, err := s.jwt.GenerateAccessToken(userID, tenantID)
	if err != nil {
		return Session{}, err
	}
	refresh, err := NewRefreshToken()
	if err != nil {
		return Session{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Session{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens(user_id,tenant_id,token_hash,expires_at) VALUES ($1,$2,$3,$4)`, userID, tenantID, hashToken(refresh), time.Now().Add(s.refreshTTL)); err != nil {
		return Session{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES ($1,$2,'auth.login_success','user',$2)`, tenantID, userID, userID); err != nil {
		return Session{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, err
	}
	return Session{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", ExpiresIn: int64(s.jwt.ttl.Seconds())}, nil
}

func (s *Service) userByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.db.QueryRow(ctx, `SELECT id::text,name,email,password_hash,status FROM users WHERE lower(email)=lower($1) AND deleted_at IS NULL`, email).
		Scan(&u.ID, &u.Name, &u.Email, &u.PasswordHash, &u.Status)
	return u, err
}

func (s *Service) tenantByCode(ctx context.Context, code string) (Tenant, error) {
	var t Tenant
	err := s.db.QueryRow(ctx, `SELECT id::text,code,status FROM tenants WHERE lower(code)=lower($1)`, code).Scan(&t.ID, &t.Code, &t.Status)
	return t, err
}

func (s *Service) activeMembership(ctx context.Context, tenantID, userID string) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2 AND status='active')`, tenantID, userID).Scan(&ok)
	return ok, err
}

func (s *Service) audit(ctx context.Context, tenantID *string, actorID *string, action, targetType string, targetID *string, metadata map[string]any) error {
	_, err := s.db.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES ($1,$2,$3,$4,$5,COALESCE($6,'{}'::jsonb))`, tenantID, actorID, action, targetType, targetID, metadata)
	return err
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

var (
	ErrAuth     = errors.New("authentication failed")
	ErrInactive = errors.New("inactive user, membership, or tenant")
)
