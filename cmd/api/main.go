package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"crew-auth/internal/auth/authn"
	"crew-auth/internal/auth/bootstrap"
	"crew-auth/internal/platform/config"
	"crew-auth/internal/platform/database"
	"crew-auth/internal/router"
	"crew-auth/internal/workforce/employeeaccount"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "err", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.IsDev() {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))
	} else {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := database.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	rdb, err := database.OpenRedis(cfg.RedisURL)
	if err != nil {
		slog.Warn("redis unavailable; rate limiting disabled", "err", err.Error())
		rdb = nil
	}

	key, err := authn.LoadOrCreateKey(cfg.JWTPrivateKeyPath, cfg.IsDev())
	if err != nil {
		return err
	}
	tokens := authn.NewTokenIssuer(key, cfg.JWTKeyID, cfg.JWTIssuer, cfg.AccessTTL)
	authSvc := authn.NewService(pool, tokens)
	authHTTP := authn.NewHandler(authSvc, tokens)
	bootstrapHTTP := bootstrap.NewHandler(bootstrap.NewService(pool, authSvc))
	empAcctSvc := employeeaccount.NewService(pool)
	empAcctHTTP := employeeaccount.NewHandler(empAcctSvc)

	engine, err := router.New(router.Deps{
		Config: cfg, DB: pool, Redis: rdb,
		AuthHTTP: authHTTP, BootstrapHTTP: bootstrapHTTP, EmployeeAccountHTTP: empAcctHTTP,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{Addr: cfg.HTTPAddr, Handler: engine, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("hrms api listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
