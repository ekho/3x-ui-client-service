package gateway

import (
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// All upstream headers are private unless explicitly selected. Never
// reflect a device ID, panel title, filename, URL or unfiltered usage field.
func copyDeviceStatus(dst, src http.Header) bool {
	found := false
	for _, suffix := range []string{"Active", "Blocked", "Not-Supported", "Limit", "Max-Devices-Reached"} {
		name := "X-Hwid-" + suffix
		if src.Get(name) == "true" {
			dst.Set(name, "true")
			found = true
		}
	}
	return found
}

// Round to the nearest tenth of a binary GiB without overflowing large
// int64 counters. An active plan must not appear exhausted due to rounding.
func publicUsage(value string) (string, int64) {
	numbers := map[string]int64{}
	for _, pair := range strings.Split(value, ";") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		name, v, ok := strings.Cut(pair, "=")
		if !ok {
			return "", 0
		}
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "upload", "download", "total", "expire":
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			_, duplicate := numbers[name]
			if err != nil || n < 0 || duplicate {
				return "", 0
			}
			numbers[name] = n
		}
	}
	total, expire := numbers["total"], numbers["expire"]
	var fields []string
	if total > 0 {
		if numbers["upload"] > math.MaxInt64-numbers["download"] {
			return "", 0
		}
		used := numbers["upload"] + numbers["download"]
		const unit int64 = 1 << 30
		if used > math.MaxInt64-unit {
			return "", 0
		}
		tenths := (used%unit*10 + unit/2) / unit
		rounded := used/unit*unit + (tenths*unit+5)/10
		if used < total && rounded >= total {
			rounded = used/unit*unit + ((used%unit*10/unit)*unit)/10
		}
		if used >= total {
			rounded = total
		}
		if _, up := numbers["upload"]; up || numbers["download"] > 0 {
			fields = append(fields, fmt.Sprintf("upload=0; download=%d", rounded))
		}
		fields = append(fields, fmt.Sprintf("total=%d", total))
	}
	if expire > 0 {
		fields = append(fields, fmt.Sprintf("expire=%d", expire))
	}
	return strings.Join(fields, "; "), expire
}

var validOption = regexp.MustCompile(`^(0|1|true|false|proxy|tcp|icmp|http|https|system|gvisor|mixed)$`)

func encoded(s string) string { return "base64:" + base64.StdEncoding.EncodeToString([]byte(s)) }

func (g *gateway) metadata(h, src http.Header, m route, app string, result Result) {
	kind, ext := "text/plain; charset=utf-8", "txt"
	switch {
	case m.format == "clash" || m.format == "yaml" || (m.base == g.cfg.ClashPath && m.format == ""):
		ext = "yaml"
	case result.Body != nil || m.format == "json" || m.format == "sing-box" || m.format == "singbox" ||
		strings.EqualFold(strings.TrimSpace(strings.SplitN(src.Get("Content-Type"), ";", 2)[0]), "application/json") ||
		(m.format == "" && m.base == g.cfg.JSONPath):
		kind, ext = "application/json; charset=utf-8", "json"
	}
	h.Set("Content-Type", kind)
	h.Set("Content-Disposition", `attachment; filename="subscription.`+ext+`"`)
	if n, err := strconv.ParseUint(src.Get("Profile-Update-Interval"), 10, 32); err == nil && n > 0 {
		h.Set("Profile-Update-Interval", strconv.FormatUint(n, 10))
	}
	usage, expire := publicUsage(src.Get("Subscription-Userinfo"))
	if usage != "" {
		h.Set("Subscription-Userinfo", usage)
	}
	title, message := g.cfg.Title, g.cfg.Message
	if result.Reverse {
		if g.cfg.ReverseTitle != "" {
			title = g.cfg.ReverseTitle
		}
		if g.cfg.ReverseMessage != "" {
			message = g.cfg.ReverseMessage
		}
	}
	h.Set("Profile-Title", encoded(title))
	if app == "" {
		return
	}
	page := g.cfg.PublicURL + g.cfg.RawPath + "/" + m.key + "?html=1"
	support := page + "&chat=1"
	h.Set("Profile-Web-Page-Url", page)
	h.Set("Support-Url", support)
	if strings.HasPrefix(strings.ToLower(result.Routing), app+"://") {
		h.Set("Routing", result.Routing)
		h.Set("Routing-Enable", "true")
	}
	if app == "happ" {
		for _, k := range []string{"Ping-Type", "Hide-Settings", "Subscription-Always-Hwid-Enable", "Tun-Mode", "Tun-Type", "Subscription-Autoconnect", "Subscription-Autoconnect-Type"} {
			if v := src.Get(k); validOption.MatchString(v) {
				h.Set(k, v)
			}
		}
		h.Set("Sub-Info-Color", "green")
		if message != "" {
			h.Set("Sub-Info-Text", message)
		}
		h.Set("Sub-Info-Button-Text", "Поддержка")
		h.Set("Sub-Info-Button-Link", support)
		flag := "0"
		if expire > 0 {
			flag = "1"
			if g.cfg.RenewURL != "" {
				h.Set("Sub-Expire-Button-Link", g.cfg.RenewURL)
			}
		}
		h.Set("Sub-Expire", flag)
		h.Set("Notification-Subs-Expire", flag)
		return
	}
	h.Set("Routing-Geo-Update-Interval", "168")
	if message != "" {
		h.Set("Profile-Description", encoded(message))
	}
	announcement := "Нужна помощь с подключением? Напишите в поддержку."
	target := support
	now := time.Now().Unix()
	if expire > 0 && expire <= now+3*86400 {
		announcement = "До окончания подписки осталось не больше трёх дней. Продлить подписку"
		if expire <= now {
			announcement = "Срок подписки истёк. Продлить подписку"
		}
		if g.cfg.RenewURL != "" {
			target = g.cfg.RenewURL
		}
	}
	h.Set("Announce", encoded(announcement))
	h.Set("Announce-Url", target)
}
