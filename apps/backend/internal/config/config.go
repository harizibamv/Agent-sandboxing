// Package config loads settings from SANDBOX_ environment variables.
//
// A dot separates levels, as in the boilerplate: SANDBOX_DATABASE.HOST sets database.host.
package config

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/v2"
)

// Prefix is the prefix of every environment variable this service reads.
const Prefix = "SANDBOX_"

// EnvProduction is the value of primary.env in production.
const EnvProduction = "production"

type Config struct {
	Primary  Primary        `koanf:"primary"`
	Server   ServerConfig   `koanf:"server"`
	Database DatabaseConfig `koanf:"database"`
	Redis    RedisConfig    `koanf:"redis"`
	Auth     AuthConfig     `koanf:"auth"`
	Blob     BlobConfig     `koanf:"blob"`
	Policy   PolicyConfig   `koanf:"policy"`
	Quota    QuotaConfig    `koanf:"quota"`
	Host     HostConfig     `koanf:"host"`
	Proxy    ProxyConfig    `koanf:"proxy"`
	Otel     OtelConfig     `koanf:"otel"`
}

type Primary struct {
	Env      string `koanf:"env" validate:"required,oneof=local test production"`
	LogLevel string `koanf:"log_level" validate:"oneof=debug info warn error"`
}

type ServerConfig struct {
	Port               string        `koanf:"port" validate:"required,numeric"`
	MetricsPort        string        `koanf:"metrics_port" validate:"required,numeric"`
	ReadTimeout        time.Duration `koanf:"read_timeout" validate:"gt=0"`
	WriteTimeout       time.Duration `koanf:"write_timeout" validate:"gt=0"`
	IdleTimeout        time.Duration `koanf:"idle_timeout" validate:"gt=0"`
	ShutdownTimeout    time.Duration `koanf:"shutdown_timeout" validate:"gt=0"`
	CORSAllowedOrigins string        `koanf:"cors_allowed_origins"`
	RatePerSecond      int           `koanf:"rate_per_second" validate:"gt=0"`
	RateBurst          int           `koanf:"rate_burst" validate:"gt=0"`
}

type DatabaseConfig struct {
	Host            string        `koanf:"host" validate:"required"`
	Port            int           `koanf:"port" validate:"required"`
	User            string        `koanf:"user" validate:"required"`
	Password        string        `koanf:"password"`
	Name            string        `koanf:"name" validate:"required"`
	SSLMode         string        `koanf:"ssl_mode" validate:"required"`
	MaxOpenConns    int32         `koanf:"max_open_conns" validate:"gt=0"`
	MinIdleConns    int32         `koanf:"max_idle_conns" validate:"gte=0"`
	ConnMaxLifetime time.Duration `koanf:"conn_max_lifetime" validate:"gt=0"`
	ConnMaxIdleTime time.Duration `koanf:"conn_max_idle_time" validate:"gt=0"`
	// Role passwords are read only by `sandbox migrate`.
	APIPassword    string `koanf:"api_password"`
	WorkerPassword string `koanf:"worker_password"`
	HostPassword   string `koanf:"host_password"`
}

type RedisConfig struct {
	// Address is host:port, not a URL.
	Address string `koanf:"address" validate:"required"`
}

type AuthConfig struct {
	// Provider is "local" (development and tests only) or "clerk".
	Provider    string `koanf:"provider" validate:"oneof=local clerk"`
	LocalSecret string `koanf:"local_secret"`
	ClerkSecret string `koanf:"clerk_secret"`
}

type BlobConfig struct {
	Dir string `koanf:"dir" validate:"required"`
}

type PolicyConfig struct {
	File string `koanf:"file" validate:"required"`
}

type QuotaConfig struct {
	MaxRuns      int `koanf:"max_runs" validate:"gt=0"`
	MaxVCPU      int `koanf:"max_vcpu" validate:"gt=0"`
	MaxMemoryMiB int `koanf:"max_memory_mib" validate:"gt=0"`
}

type HostConfig struct {
	ID           string        `koanf:"id" validate:"required"`
	Driver       string        `koanf:"driver" validate:"oneof=gvisor runc-dev"`
	Slots        int           `koanf:"slots" validate:"gt=0,lte=1000"`
	WarmPool     int           `koanf:"warm_pool" validate:"gte=0"`
	PoolMaxAge   time.Duration `koanf:"pool_max_age" validate:"gt=0"`
	RunDir       string        `koanf:"run_dir" validate:"required"`
	RootfsDir    string        `koanf:"rootfs_dir" validate:"required"`
	CgroupRoot   string        `koanf:"cgroup_root" validate:"required"`
	Lease        time.Duration `koanf:"lease" validate:"gt=0"`
	ReapInterval time.Duration `koanf:"reap_interval" validate:"gt=0"`
}

type ProxyConfig struct {
	Socket         string `koanf:"socket" validate:"required"`
	CredentialFile string `koanf:"credential_file"`
	ExtraCAFile    string `koanf:"extra_ca_file"`
}

type OtelConfig struct {
	// Endpoint is an OTLP/HTTP collector URL. Empty turns trace export off.
	Endpoint string `koanf:"endpoint"`
}

func defaults() Config {
	return Config{
		Primary: Primary{LogLevel: "info"},
		Server: ServerConfig{
			Port: "8080", MetricsPort: "9090", ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
			IdleTimeout: 60 * time.Second, ShutdownTimeout: 25 * time.Second, RatePerSecond: 20, RateBurst: 40,
		},
		Database: DatabaseConfig{
			Port: 5432, SSLMode: "require", MaxOpenConns: 10, MinIdleConns: 2,
			ConnMaxLifetime: 30 * time.Minute, ConnMaxIdleTime: 5 * time.Minute,
		},
		Auth:   AuthConfig{Provider: "clerk"},
		Blob:   BlobConfig{Dir: "/var/lib/sandbox/blobs"},
		Policy: PolicyConfig{File: "/etc/sandbox/policies.json"},
		Quota:  QuotaConfig{MaxRuns: 20, MaxVCPU: 40, MaxMemoryMiB: 81920},
		Host: HostConfig{
			ID: "local", Driver: "gvisor", Slots: 4, WarmPool: 2, PoolMaxAge: 30 * time.Minute, RunDir: "/run/sandbox",
			RootfsDir: "/opt/sandbox/rootfs", CgroupRoot: "/sys/fs/cgroup", Lease: 30 * time.Second, ReapInterval: 30 * time.Second,
		},
		Proxy: ProxyConfig{Socket: "/run/sandbox-proxy/control.sock"},
	}
}

// Load reads the environment. It returns errors instead of exiting, so callers stay testable.
func Load() (*Config, error) { return load(nil) }

// LoadProxy checks only what the proxy process gets. It has no database or Redis settings on purpose.
func LoadProxy() (*Config, error) {
	cfg, err := read(nil)
	if err != nil {
		return nil, err
	}
	v := validator.New()
	return cfg, errors.Join(v.Struct(cfg.Primary), v.Struct(cfg.Server), v.Struct(cfg.Policy), v.Struct(cfg.Proxy))
}

func load(environ func() []string) (*Config, error) {
	cfg, err := read(environ)
	if err != nil {
		return nil, err
	}
	if err := validator.New().Struct(cfg); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, cfg.check()
}

func read(environ func() []string) (*Config, error) {
	k := koanf.New(".")
	err := k.Load(env.Provider(".", env.Opt{
		Prefix:      Prefix,
		EnvironFunc: environ,
		TransformFunc: func(key, value string) (string, any) {
			return strings.ToLower(strings.TrimPrefix(key, Prefix)), value
		},
	}), nil)
	if err != nil {
		return nil, fmt.Errorf("read environment: %w", err)
	}
	cfg := defaults()
	if err := k.Unmarshal("", &cfg); err != nil {
		return nil, fmt.Errorf("parse environment: %w", err)
	}
	return &cfg, nil
}

func (c *Config) check() error {
	var errList []error
	if _, _, err := net.SplitHostPort(c.Redis.Address); err != nil {
		errList = append(errList, fmt.Errorf("redis.address must be host:port, not a URL: %w", err))
	}
	prod := c.Primary.Env == EnvProduction
	switch c.Auth.Provider {
	case "local":
		if prod {
			errList = append(errList, errors.New("auth.provider=local is refused in production"))
		}
		if len(c.Auth.LocalSecret) < 32 {
			errList = append(errList, errors.New("auth.local_secret must have at least 32 characters"))
		}
	case "clerk":
		if c.Auth.ClerkSecret == "" {
			errList = append(errList, errors.New("auth.clerk_secret is required"))
		}
	}
	if prod && c.Host.Driver == "runc-dev" {
		errList = append(errList, errors.New("host.driver=runc-dev is refused in production"))
	}
	return errors.Join(errList...)
}
