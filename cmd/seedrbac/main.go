// cmd/seedrbac seeds the global security.permissions catalog: one "read" and one "manage" row
// per table in every RBAC-gated schema (everything except "legacy"). Permissions are global (not
// per-tenant); roles and their grants are created per tenant by cmd/bootstrap, which reads this
// catalog.
//
// Safe to re-run: it skips any (schema, table, action) that already has a row.
package main

import (
	"context"
	"fmt"
	"log"

	"crew-auth/internal/platform/config"
	"crew-auth/internal/platform/database"
)

var gatedSchemas = []string{
	"security", "foundation", "workforce",
	"attendance", "leaves", "compensation", "compliance", "payroll", "loans", "reimbursements",
	"productivity", "taskmanagement", "workrequests",
	"assets", "crm", "recruit", "contractors", "kiosk", "chatbot", "analytics", "integration", "ops",
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	pool, err := database.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	rows, err := pool.Query(ctx, `
		SELECT table_schema, table_name FROM information_schema.tables
		WHERE table_schema = ANY($1) AND table_type = 'BASE TABLE'
		ORDER BY table_schema, table_name`, gatedSchemas)
	if err != nil {
		log.Fatal(err)
	}
	type tbl struct{ schema, name string }
	var tables []tbl
	for rows.Next() {
		var t tbl
		if err := rows.Scan(&t.schema, &t.name); err != nil {
			log.Fatal(err)
		}
		tables = append(tables, t)
	}
	rows.Close()

	inserted, skipped := 0, 0
	for _, t := range tables {
		for _, action := range []string{"read", "manage"} {
			code := fmt.Sprintf("%s.%s.%s", t.schema, t.name, action)
			var exists bool
			if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM security.permissions WHERE code = $1)", code).Scan(&exists); err != nil {
				log.Fatal(err)
			}
			if exists {
				skipped++
				continue
			}
			desc := fmt.Sprintf("%s %s.%s", capitalize(action), t.schema, t.name)
			_, err := pool.Exec(ctx, `
				INSERT INTO security.permissions (code, description, child_permission, module, resource, action, is_system, is_active)
				VALUES ($1, $2, $1, $3, $4, $5, true, true)`, code, desc, t.schema, t.name, action)
			if err != nil {
				log.Fatal("insert permission ", code, ": ", err)
			}
			inserted++
		}
	}
	fmt.Println("tables scanned:", len(tables), "permissions inserted:", inserted, "already present:", skipped)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return string(s[0]-32) + s[1:]
}
