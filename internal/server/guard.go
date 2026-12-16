package server

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// guardOrigin rejects requests whose Host or Origin is not an expected local
// name. A page on another site that rebinds its DNS name to 127.0.0.1 still
// sends its own name in both headers, so this stops DNS rebinding and other
// browser-driven access. Clients that send no Origin (curl, scripts) pass.
func (h *handler) guardOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hostAllowed(hostOnly(r.Host)) {
			writeError(w, http.StatusForbidden, "host not allowed")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !h.hostAllowed(u.Hostname()) {
				writeError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (h *handler) hostAllowed(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	_, ok := h.allowedHosts[host]
	return ok
}

// hostOnly strips an optional port from a Host header value.
func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
