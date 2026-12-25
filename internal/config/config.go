// Package config reads deployment settings without ever printing secrets.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ekho/3x-ui-client-service/internal/adminlimits"
)

const prefix = "CLIENT_SERVICE_"

type Config struct {
	AdminLimits                                                                                                adminlimits.Config
	Public, Upstream, PanelURL, Raw, JSON, Clash, Title, SupportURL, RenewURL, Message, PolicyPath, SQLitePath string
	RotationVersion, PreviousRotationVersion                                                                   string
	Cabinet, Rotation, Admin, Activation, Passkeys, Devices, Chat, Enforce, DisableFeedCache                   bool
	Groups                                                                                                     []string
	Trusted                                                                                                    []netip.Prefix
	Secrets                                                                                                    map[string]string
	Until                                                                                                      map[string]time.Time
}

func (c Config) Key(k string) []byte { return []byte(c.Secrets[k]) }
func get(name, def string) string {
	if v, ok := os.LookupEnv(prefix + name); ok {
		return v
	}
	return def
}
func secret(k string) (string, error) {
	v, a := os.LookupEnv(prefix + k)
	file, b := os.LookupEnv(prefix + k + "_FILE")
	if a && b {
		return "", errors.New("set only the value or the file")
	}
	if b {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", errors.New("cannot read file")
		}
		v = strings.TrimRight(string(data), "\r\n")
	}
	if (a || b) && strings.TrimSpace(v) == "" {
		return "", errors.New("empty secret")
	}
	return v, nil
}
func Load() (Config, error) {
	c := Config{Public: strings.TrimRight(get("PUBLIC_URL", "https://localhost"), "/"), Upstream: get("UPSTREAM", ""), PanelURL: get("PANEL_URL", ""), Raw: get("RAW_PATH", "/sub"), JSON: get("JSON_PATH", "/json"), Clash: get("CLASH_PATH", "/clash"), Title: get("TITLE", "VPN"), Message: get("MESSAGE", ""), SupportURL: get("SUPPORT_URL", ""), RenewURL: get("RENEW_URL", ""), PolicyPath: get("POLICY_FILE", ""), SQLitePath: get("SQLITE_PATH", "/data/client-service.db"), Secrets: map[string]string{}, Until: map[string]time.Time{}}
	u, e := url.Parse(c.Public)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("invalid PUBLIC_URL")
	}
	c.AdminLimits, e = adminlimits.Parse(get("ADMIN_LIMITS", "{}"))
	if e != nil {
		return c, e
	}
	for k, p := range map[string]*bool{"ADMIN_ENFORCE_LIMITS": &c.AdminLimits.Enforce, "ROTATION_ENABLED": &c.Rotation, "CABINET_ENABLED": &c.Cabinet, "ADMIN_ENABLED": &c.Admin, "ACTIVATION_ENABLED": &c.Activation, "PASSKEYS_ENABLED": &c.Passkeys, "DEVICES_ENABLED": &c.Devices, "CHAT_V1_ENABLED": &c.Chat, "ENFORCE_LIMITS": &c.Enforce, "DISABLE_FEED_CACHE": &c.DisableFeedCache} {
		switch get(k, "false") {
		case "true":
			*p = true
		case "false":
		default:
			return c, fmt.Errorf("%s must be true or false", k)
		}
	}
	for _, k := range strings.Fields("ROTATION_KEY PREVIOUS_ROTATION_KEY DB_DSN XUI_API_TOKEN PIN_PEPPER SESSION_KEY OTP_KEY ADMIN_API_TOKEN CHAT_KEY CHAT_URL CHAT_USERNAME CHAT_PASSWORD PREVIOUS_PIN_PEPPER PREVIOUS_SESSION_KEY PREVIOUS_OTP_KEY PREVIOUS_CHAT_KEY PREVIOUS_ADMIN_API_TOKEN") {
		value, err := secret(k)
		if err != nil {
			return c, fmt.Errorf("%s: %w", k, err)
		}
		c.Secrets[k] = value
	}
	for k, d := range map[string]time.Duration{"SESSION_KEY": 720 * time.Hour, "OTP_KEY": 15 * time.Minute, "CHAT_KEY": time.Hour, "ADMIN_API_TOKEN": 24 * time.Hour} {
		if prev := c.Secrets["PREVIOUS_"+k]; prev != "" {
			until, err := time.Parse(time.RFC3339, get("PREVIOUS_"+k+"_UNTIL", ""))
			if err != nil || len(prev) < 32 || until.After(time.Now().Add(d)) {
				return c, fmt.Errorf("invalid grace period for %s", k)
			}
			if time.Now().Before(until) {
				c.Until[k] = until
			} else {
				delete(c.Secrets, "PREVIOUS_"+k)
			}
		}
	}
	c.RotationVersion = get("ROTATION_VERSION", "v1")
	c.PreviousRotationVersion = get("PREVIOUS_ROTATION_VERSION", "")
	if c.Rotation {
		if !c.Cabinet || len(c.Key("ROTATION_KEY")) != 32 || strings.TrimSpace(c.RotationVersion) == "" {
			return c, errors.New("rotation requires cabinet, version and a 32-byte ROTATION_KEY")
		}
		prev := c.Secrets["PREVIOUS_ROTATION_KEY"]
		if prev != "" || c.PreviousRotationVersion != "" {
			if len(prev) != 32 || strings.TrimSpace(c.PreviousRotationVersion) == "" || c.PreviousRotationVersion == c.RotationVersion || prev == c.Secrets["ROTATION_KEY"] {
				return c, errors.New("invalid previous rotation key or version")
			}
		}
	}
	if c.Admin && len(c.Key("ADMIN_API_TOKEN")) < 32 {
		return c, errors.New("admin token required (at least 32 bytes)")
	}
	if c.Activation && !c.Admin {
		return c, errors.New("activation requires admin API")
	}
	if !c.Cabinet && (c.Admin || c.Passkeys || c.Devices || c.Chat) {
		return c, errors.New("cabinet required")
	}
	c.Groups = strings.Fields(get("USER_GROUPS", ""))
	if c.Cabinet && (len(c.Groups) == 0 || c.PanelURL == "" || len(c.Key("PIN_PEPPER")) < 32 || len(c.Key("SESSION_KEY")) < 32) {
		return c, errors.New("cabinet requires USER_GROUPS, panel and authentication keys")
	}
	if (c.PanelURL != "") != (c.Secrets["XUI_API_TOKEN"] != "") {
		return c, errors.New("incomplete panel configuration")
	}
	for _, s := range strings.Fields(get("TRUSTED_PROXIES", "")) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 {
			return c, errors.New("invalid trusted proxy CIDR")
		}
		c.Trusted = append(c.Trusted, p)
	}
	return c, nil
}
