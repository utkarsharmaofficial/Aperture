// Command gateway runs the Aperture MCP gateway.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5"

	apauth "github.com/utkarsharmaofficial/aperture/internal/auth"
	"github.com/utkarsharmaofficial/aperture/internal/config"
	"github.com/utkarsharmaofficial/aperture/internal/credentials"
	"github.com/utkarsharmaofficial/aperture/internal/gateway"
	"github.com/utkarsharmaofficial/aperture/internal/pins"
	"github.com/utkarsharmaofficial/aperture/internal/policy"
	"github.com/utkarsharmaofficial/aperture/internal/registry"
	"github.com/utkarsharmaofficial/aperture/internal/server"
	"github.com/utkarsharmaofficial/aperture/internal/store"
)

const (
	reloadInterval = 10 * time.Second
	sessionTTL     = 12 * time.Hour
	eventTTL       = 30 * time.Minute
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	db, keys, err := backends(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer db.Close()

	engine, err := policy.New(ctx, cfg.PolicyDir)
	if err != nil {
		return err
	}
	authn, err := apauth.New(ctx, apauth.Config{Issuer: cfg.Issuer, JWKSURL: cfg.JWKSURL, Resource: cfg.Resource(), RolesClaim: cfg.RolesClaim}, log)
	if err != nil {
		return err
	}
	broker := credentials.NewBroker(keys, db)
	svc := &gateway.Service{Store: db, Policy: engine, Broker: broker, Pins: &pins.Checker{Store: db, Log: log}, Log: log, CatalogTTL: cfg.CatalogTTL}
	loadRegistry := func() error {
		raw, err := os.ReadFile(cfg.RegistryFile)
		if errors.Is(err, fs.ErrNotExist) {
			// In Kubernetes the operator may not have written it yet.
			log.Warn("registry file does not exist yet", "file", cfg.RegistryFile)
			svc.SetServers(nil)
			return nil
		}
		if err != nil {
			return err
		}
		servers, err := registry.Parse(raw, cfg.AllowInsecure)
		if err != nil {
			return err
		}
		svc.SetServers(servers)
		log.Info("registry loaded", "servers", len(servers))
		return nil
	}
	if err := loadRegistry(); err != nil {
		return err
	}
	go watch(ctx, cfg.RegistryFile, log, loadRegistry)
	go watch(ctx, cfg.PolicyDir, log, func() error {
		if err := engine.Reload(ctx); err != nil {
			return err
		}
		log.Info("policy reloaded")
		return nil
	})
	go expire(ctx, db, log)

	handler := server.Handler(svc, authn, cfg.AllowedOrigins, log)
	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("gateway listening", "addr", cfg.Listen, "resource", cfg.Resource())
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	// Running calls get time to finish.
	shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

func backends(ctx context.Context, cfg config.Config, log *slog.Logger) (store.Store, credentials.KeyService, error) {
	var keys credentials.KeyService
	var password func(context.Context, *pgx.ConnConfig) (string, error)
	if cfg.KMSKeyID != "" || cfg.DBIAMAuth {
		aws, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, nil, err
		}
		if cfg.KMSKeyID != "" {
			keys = &credentials.KMS{API: kms.NewFromConfig(aws), KeyID: cfg.KMSKeyID}
		}
		if cfg.DBIAMAuth {
			password = func(ctx context.Context, c *pgx.ConnConfig) (string, error) {
				return auth.BuildAuthToken(ctx, fmt.Sprintf("%s:%d", c.Host, c.Port), aws.Region, c.User, aws.Credentials)
			}
		}
	}
	if keys == nil {
		local, err := credentials.NewLocal(cfg.MasterKey)
		if err != nil {
			return nil, nil, err
		}
		log.Warn("using a local master key; use KMS in production")
		keys = local
	}
	if cfg.DatabaseURL == "" {
		log.Warn("no database configured; state is lost on restart and cannot be shared by replicas")
		return store.NewMemory(), keys, nil
	}
	connect, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	db, err := store.NewPostgres(connect, cfg.DatabaseURL, password)
	if err != nil {
		return nil, nil, err
	}
	return db, keys, nil
}

// watch calls reload when the content below path changes. If it fails, the
// previous configuration stays active and the next change is tried again.
// Polling copes with the symlink swaps of mounted ConfigMaps.
func watch(ctx context.Context, path string, log *slog.Logger, reload func() error) {
	last := fingerprint(path)
	for tick := time.NewTicker(reloadInterval); ; {
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
		now := fingerprint(path)
		if now == last {
			continue
		}
		last = now
		if err := reload(); err != nil {
			log.Error("reload failed, keeping the previous configuration", "path", path, "err", err)
		}
	}
}

func fingerprint(path string) [32]byte {
	h := sha256.New()
	add := func(p string) {
		if raw, err := os.ReadFile(p); err == nil {
			fmt.Fprintf(h, "%s %d ", p, len(raw))
			h.Write(raw)
		}
	}
	if entries, err := os.ReadDir(path); err == nil {
		for _, e := range entries {
			add(filepath.Join(path, e.Name()))
		}
	} else {
		add(path)
	}
	return [32]byte(h.Sum(nil))
}

func expire(ctx context.Context, db store.Store, log *slog.Logger) {
	for tick := time.NewTicker(5 * time.Minute); ; {
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
			if err := db.Expire(ctx, time.Now().Add(-sessionTTL), time.Now().Add(-eventTTL)); err != nil {
				log.Error("expiry failed", "err", err)
			}
		}
	}
}
