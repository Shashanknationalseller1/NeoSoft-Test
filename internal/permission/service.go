package permission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	redisclient "github.com/redis/go-redis/v9"

	"NeoSoft-Test/internal/response"
)

type Service struct {
	db    *pgxpool.Pool
	redis *redisclient.Client
	ttl   time.Duration
}

func NewService(db *pgxpool.Pool, redis *redisclient.Client, ttl time.Duration) *Service {
	return &Service{db: db, redis: redis, ttl: ttl}
}

func (s *Service) ValidateSession(ctx context.Context, tenantID, userID string) error {
	var tenantStatus, membershipStatus string
	err := s.db.QueryRow(ctx, `
		SELECT t.status, tu.status
		FROM tenants t
		JOIN tenant_users tu ON tu.tenant_id=t.id
		JOIN users u ON u.id=tu.user_id
		WHERE t.id=$1 AND u.id=$2 AND u.deleted_at IS NULL AND u.status='active'`,
		tenantID, userID).Scan(&tenantStatus, &membershipStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return response.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if tenantStatus != "active" || membershipStatus != "active" {
		return response.ErrInactive
	}
	return nil
}

func (s *Service) HasPermission(ctx context.Context, tenantID, userID, permission string) (bool, error) {
	perms, err := s.permissions(ctx, tenantID, userID)
	if err != nil {
		return false, err
	}
	for _, p := range perms {
		if p == permission {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) permissions(ctx context.Context, tenantID, userID string) ([]string, error) {
	key := s.key(tenantID, userID)
	cached, err := s.redis.Get(ctx, key).Result()
	if err == nil {
		var values []string
		if json.Unmarshal([]byte(cached), &values) == nil {
			return values, nil
		}
	}
	if err != nil && err != redisclient.Nil {
		return nil, response.ErrForbidden
	}
	rows, err := s.db.Query(ctx, `
		SELECT DISTINCT p.resource || ':' || p.action
		FROM user_roles ur
		JOIN roles r ON r.id=ur.role_id AND r.tenant_id=ur.tenant_id
		JOIN role_permissions rp ON rp.role_id=r.id
		JOIN permissions p ON p.id=rp.permission_id
		WHERE ur.tenant_id=$1 AND ur.user_id=$2
		ORDER BY 1`, tenantID, userID)
	if err != nil {
		return nil, response.ErrForbidden
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	bytes, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	if err := s.redis.Set(ctx, key, bytes, s.ttl).Err(); err != nil {
		return nil, response.ErrForbidden
	}
	return out, nil
}

func (s *Service) InvalidateUser(ctx context.Context, tenantID, userID string) error {
	return s.redis.Del(ctx, s.key(tenantID, userID)).Err()
}

func (s *Service) InvalidateTenant(ctx context.Context, tenantID string) error {
	iter := s.redis.Scan(ctx, 0, fmt.Sprintf("rbac:%s:*", tenantID), 100).Iterator()
	var keys []string
	for iter.Next(ctx) {
		keys = append(keys, iter.Val())
	}
	if err := iter.Err(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	return s.redis.Del(ctx, keys...).Err()
}

func (s *Service) key(tenantID, userID string) string {
	return fmt.Sprintf("rbac:%s:%s", tenantID, userID)
}
