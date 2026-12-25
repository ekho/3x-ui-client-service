// Package adminlimits implements process-local quotas for the separate admin listener.
package adminlimits

import (
	"encoding/json"
	"errors"
	"fmt"
)

type Config struct {
	Enforce bool
	values  map[string]int
}

var defaults = map[string]int{
	"perSecond": 10, "concurrent": 10, "invalidPerMinute": 10, "banSeconds": 900, "rotationCooldownSeconds": 300,
	"readPerMinute": 120, "readPerHour": 3600,
	"linkPerMinute": 20, "linkPerHour": 200,
	"devicesPerMinute": 30, "devicesPerHour": 300,
	"accountsPerMinute": 20, "accountsPerHour": 200,
	"rotationPerMinute": 5, "rotationPerHour": 30,
	"protectionPerMinute": 10, "protectionPerHour": 60,
	"authPerMinute": 20, "authPerHour": 100,
	"statusPerMinute": 120, "statusPerHour": 3600,
	"diagnosticsPerMinute": 60, "diagnosticsPerHour": 1800,
	"syncPerMinute": 1, "syncPerHour": 10,
}

// Parse accepts a JSON object overriding individual numeric thresholds.
// Never print untrusted environment values on a configuration error.
func Parse(s string) (Config, error) {
	var c Config
	if json.Unmarshal([]byte(s), &c.values) != nil || c.values == nil {
		return Config{}, errors.New("ADMIN_LIMITS must be a JSON object of integer limits")
	}
	for name, v := range c.values {
		if _, ok := defaults[name]; !ok {
			return Config{}, errors.New("unknown ADMIN_LIMITS key")
		}
		if v < 1 || v > 100000 {
			return Config{}, fmt.Errorf("ADMIN_LIMITS %s out of range (1..100000)", name)
		}
	}
	return c, nil
}
func (c Config) get(k string) int {
	if v, ok := c.values[k]; ok {
		return v
	}
	return defaults[k]
}
