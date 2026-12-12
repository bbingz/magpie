package gui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Tailscale Serve replaces Tailscale-User-Login with the login of the
// device's owner on every request (https://tailscale.com/kb/1312/serve).
// Only enable this when Serve is the only way in from another computer.
// A local process or a raw port forward can supply the same headers.
func tailscaleSignIn(addr, list string) (boxSignIn, error) {
	if !loopbackPeer(addr) {
		return nil, errors.New("MAGPIE_WEB_SIGN_IN=tailscale needs a loopback listener. Bind the page to 127.0.0.1 and put Tailscale Serve in front of it")
	}
	admins := make(map[string]bool)
	for _, login := range strings.Split(list, ",") {
		login = strings.TrimSpace(login)
		if login == "" || strings.ContainsAny(login, "* \t\r\n") {
			return nil, errors.New("MAGPIE_TAILSCALE_ADMINS needs one or more exact Tailscale logins separated by commas")
		}
		admins[login] = true
	}
	return func(r *http.Request) (why, short string) {
		// Serve keeps the HTTPS request's Host. A browser reaching the
		// loopback port under a rebound name mustn't get to name a login.
		host := (&url.URL{Host: r.Host}).Hostname()
		if !loopbackPeer(r.RemoteAddr) || !strings.HasSuffix(strings.ToLower(host), ".ts.net") ||
			r.Header.Get("X-Forwarded-Proto") != "https" || len(r.Header.Values("Tailscale-Funnel-Request")) != 0 {
			return "Open magpie at the HTTPS address Tailscale Serve printed.", "outside Tailscale Serve"
		}
		logins := r.Header.Values("Tailscale-User-Login")
		if len(logins) != 1 || !admins[logins[0]] {
			return "Tailscale Serve must send one login listed in MAGPIE_TAILSCALE_ADMINS. You can also use the page's key.", "no single allowed Tailscale login"
		}
		return boxFetched(r)
	}, nil
}
