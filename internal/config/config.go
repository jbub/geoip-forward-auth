package config

import (
	"errors"
	"time"

	"github.com/urfave/cli/v2"
)

type Config struct {
	ListenAddr            string
	LogLevel              string
	CountryResolver       string
	AllowPrivate          bool
	CIDRWhitelist         []string
	CountryWhitelist      []string
	CountryBlacklist      []string
	CacheSize             int
	CacheTTL              time.Duration
	IP2LocationDatabase   string
	MaxmindDatabase       string
	ClientIPStrategy      string
	ClientIPStrategyDepth int
	ClientIPStrategyPool  []string
	TrustedProxies        []string
}

func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen-addr must be specified")
	}
	if c.LogLevel == "" {
		return errors.New("log-level must be specified")
	}
	if c.CountryResolver == "" {
		return errors.New("country-resolver must be specified")
	}
	if c.CacheSize <= 0 {
		return errors.New("cache-size must be greater than 0")
	}
	if c.CacheTTL <= 0 {
		return errors.New("cache-ttl must be greater than 0")
	}
	if c.ClientIPStrategy == "" {
		return errors.New("client-ip-strategy must be specified")
	}
	if c.ClientIPStrategy == "depth" && c.ClientIPStrategyDepth <= 0 {
		return errors.New("client-ip-strategy-depth must be greater than 0")
	}
	if c.ClientIPStrategy == "pool" && len(c.ClientIPStrategyPool) == 0 {
		return errors.New("client-ip-strategy-pool must contain at least one IP or CIDR")
	}
	return nil
}

func FromCLIContext(ctx *cli.Context) Config {
	return Config{
		ListenAddr:            ctx.String("listen-addr"),
		LogLevel:              ctx.String("log-level"),
		CountryResolver:       ctx.String("country-resolver"),
		AllowPrivate:          ctx.Bool("allow-private"),
		CIDRWhitelist:         ctx.StringSlice("cidr-whitelist"),
		CountryWhitelist:      ctx.StringSlice("country-whitelist"),
		CountryBlacklist:      ctx.StringSlice("country-blacklist"),
		CacheSize:             ctx.Int("cache-size"),
		CacheTTL:              ctx.Duration("cache-ttl"),
		IP2LocationDatabase:   ctx.String("ip2location-database"),
		MaxmindDatabase:       ctx.String("maxmind-database"),
		ClientIPStrategy:      ctx.String("client-ip-strategy"),
		ClientIPStrategyDepth: ctx.Int("client-ip-strategy-depth"),
		ClientIPStrategyPool:  ctx.StringSlice("client-ip-strategy-pool"),
		TrustedProxies:        ctx.StringSlice("trusted-proxies"),
	}
}
