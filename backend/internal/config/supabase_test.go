package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDatabaseSchemaIsolation(t *testing.T) {
	cfg := DatabaseConfig{Host: "localhost", Port: 5432, User: "runtime", DBName: "postgres", SSLMode: "disable", Schema: "business", ExtensionsSchema: "trusted_extensions"}
	require.NoError(t, cfg.ValidateSchema())
	for _, dsn := range []string{cfg.DSN(), cfg.DSNWithTimezone("UTC")} {
		require.Contains(t, dsn, `search_path='"business","trusted_extensions"'`)
		require.NotContains(t, dsn, "public")
	}
	for _, schema := range []string{"", "public", "auth", "pg_catalog", "business,public", "business'", strings.Repeat("a", 64)} {
		cfg.Schema = schema
		require.Error(t, cfg.ValidateSchema(), schema)
	}
}

func TestSupabaseConfigurationRejectsInvalidTrustInputs(t *testing.T) {
	valid := SupabaseConfig{
		Issuer: "https://identity.example/auth/v1", ClientID: "sub2api", ClientSecret: "client-secret-0123456789abcdef",
		RedirectURL: "https://sub2api.example/auth/oidc/callback", PlatformAPIURL: "http://platform:9000",
		PlatformServiceKey: strings.Repeat("k", 32), PermissionSnapshotTTLSeconds: 60, BridgeSchema: "identity_bridge", HTTPTimeoutSeconds: 5,
	}
	require.NoError(t, valid.Validate())
	for name, mutate := range map[string]func(*SupabaseConfig){
		"missing issuer":         func(c *SupabaseConfig) { c.Issuer = "" },
		"issuer with slash":      func(c *SupabaseConfig) { c.Issuer = "https://identity.example/auth/v1/" },
		"untrusted scheme":       func(c *SupabaseConfig) { c.PlatformAPIURL = "file:///tmp/platform" },
		"missing client id":      func(c *SupabaseConfig) { c.ClientID = "" },
		"missing client secret":  func(c *SupabaseConfig) { c.ClientSecret = " " },
		"weak service key":       func(c *SupabaseConfig) { c.PlatformServiceKey = "short" },
		"missing redirect":       func(c *SupabaseConfig) { c.RedirectURL = "" },
		"invalid bridge":         func(c *SupabaseConfig) { c.BridgeSchema = "public; DROP SCHEMA auth" },
		"snapshot ttl too short": func(c *SupabaseConfig) { c.PermissionSnapshotTTLSeconds = 9 },
		"unbounded snapshot ttl": func(c *SupabaseConfig) { c.PermissionSnapshotTTLSeconds = 3601 },
		"unbounded HTTP timeout": func(c *SupabaseConfig) { c.HTTPTimeoutSeconds = 31 },
	} {
		t.Run(name, func(t *testing.T) { cfg := valid; mutate(&cfg); require.Error(t, cfg.Validate()) })
	}
}

func TestJWTConfiguration(t *testing.T) {
	valid := JWTConfig{Secret: strings.Repeat("s", 32), AccessTokenExpireMinutes: 60, RefreshTokenExpireDays: 30}
	require.NoError(t, valid.Validate())
	for name, mutate := range map[string]func(*JWTConfig){
		"short secret":     func(c *JWTConfig) { c.Secret = strings.Repeat("s", 31) },
		"access too long":  func(c *JWTConfig) { c.AccessTokenExpireMinutes = 721 },
		"access missing":   func(c *JWTConfig) { c.AccessTokenExpireMinutes = 0 },
		"refresh too long": func(c *JWTConfig) { c.RefreshTokenExpireDays = 91 },
	} {
		t.Run(name, func(t *testing.T) { cfg := valid; mutate(&cfg); require.Error(t, cfg.Validate()) })
	}
}
