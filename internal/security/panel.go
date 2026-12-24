package security

import (
	"io"
	"net/http"
	"sync"
)

type panelTransport struct {
	l    *Limiter
	next http.RoundTripper
}

// PanelTransport limits actual in-flight upstream requests across all
// clients using this Limiter, including requests made by background tasks.
func (l *Limiter) PanelTransport(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return panelTransport{l, next}
}

func (t panelTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	l := t.l
	l.mu.Lock()
	if l.panel >= 50 {
		l.stats.PanelHits++
		if l.stats.Enforcing {
			l.mu.Unlock()
			if r.Body != nil {
				_ = r.Body.Close()
			}
			return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Header: http.Header{"Retry-After": {"30"}, "Cache-Control": {"no-store"}}, Body: http.NoBody, Request: r}, nil
		}
	}
	l.panel++
	l.mu.Unlock()
	release := sync.OnceFunc(func() { l.mu.Lock(); l.panel--; l.mu.Unlock() })
	resp, err := t.next.RoundTrip(r)
	if err != nil || resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		release()
		return resp, err
	}
	resp.Body = &trackedBody{resp.Body, release}
	return resp, nil
}

type trackedBody struct {
	io.ReadCloser
	release func()
}

func (b *trackedBody) Close() error { defer b.release(); return b.ReadCloser.Close() }
