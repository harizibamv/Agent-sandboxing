package database

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"strings"

	"agent-sandboxing/backend/internal/config"

	"github.com/jackc/pgx/v5"
	tern "github.com/jackc/tern/v2/migrate"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Migrate brings the schema up to date. It is a separate command, never part of service start-up.
func Migrate(ctx context.Context, c config.DatabaseConfig) (from, to int32, err error) {
	conn, err := pgx.Connect(ctx, DSN(c))
	if err != nil {
		return 0, 0, fmt.Errorf("connect: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()

	m, err := tern.NewMigrator(ctx, conn, "schema_version")
	if err != nil {
		return 0, 0, fmt.Errorf("create migrator: %w", err)
	}
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return 0, 0, fmt.Errorf("open migrations: %w", err)
	}
	if err := m.LoadMigrations(sub); err != nil {
		return 0, 0, fmt.Errorf("load migrations: %w", err)
	}
	if from, err = m.GetCurrentVersion(ctx); err != nil {
		return 0, 0, fmt.Errorf("read schema version: %w", err)
	}
	if err := m.Migrate(ctx); err != nil {
		return from, 0, fmt.Errorf("migrate: %w", err)
	}
	for role, password := range map[string]string{
		"sandbox_api": c.APIPassword, "sandbox_worker": c.WorkerPassword, "sandbox_host": c.HostPassword,
	} {
		if password == "" {
			continue
		}
		// ALTER ROLE takes no bind parameters, so quote the literal.
		quoted := "'" + strings.ReplaceAll(password, "'", "''") + "'"
		if strings.Contains(password, `\`) {
			return from, 0, fmt.Errorf("password for %s must not contain a backslash", role)
		}
		if _, err := conn.Exec(ctx, "ALTER ROLE "+pgx.Identifier{role}.Sanitize()+" PASSWORD "+quoted); err != nil {
			return from, 0, fmt.Errorf("set password for %s", role) // the driver error could repeat the SQL
		}
	}
	return from, int32(len(m.Migrations)), nil //nolint:gosec // a handful of files
}
