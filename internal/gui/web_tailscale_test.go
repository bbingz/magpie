package gui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/gateway"
)

// Serve replaces the caller's identity headers on each request. A tagged
// device and a request through Funnel have no login at all.
func TestTailscaleSignIn(t *testing.T) {
	onePortHome(t)
	t.Setenv("MAGPIE_WEB_SIGN_IN", "tailscale")
	t.Setenv("MAGPIE_TAILSCALE_ADMINS", "alice@example.com, bob@example.com")
	web := &Web{Addr: "127.0.0.1:3430"}
	box, err := webBoxSignIn(web)
	if err != nil || web.BoxLink != "" {
		t.Fatalf("Tailscale sign-in: %v, LazyCat link %q", err, web.BoxLink)
	}
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := webServed("3430", onePortWebKey, "", box, page)
	request := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr, r.Host = "127.0.0.1:41234", "nas.tail1234.ts.net:8443"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-For", "100.64.0.7")
		r.Header.Set("Tailscale-User-Login", "alice@example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return r
	}
	check := func(name string, r *http.Request, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		// Other gateway tests can exhaust the shared failed-key bucket.
		throttled := r.URL.Path == "/v1/models" && want == http.StatusUnauthorized && w.Code == http.StatusTooManyRequests
		if (w.Code != want && !throttled) || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s: got %d, want %d without a cookie, headers %v", name, w.Code, want, w.Header())
		}
	}
	r := request("GET", "/")
	r.Header.Set("Sec-Fetch-Site", "none")
	check("opening the page", r, http.StatusTeapot)
	r = request("POST", "/api/settings")
	r.RemoteAddr, r.Host = "[::1]:41234", "nas.tail1234.ts.net"
	r.Header.Set("Tailscale-User-Login", "bob@example.com")
	check("a second administrator", r, http.StatusTeapot)
	for _, login := range []string{"", "other@example.com", "Alice@example.com", "alice@example.com.evil", "alice@example.com, bob@example.com"} {
		r = request("GET", "/api/state")
		r.Header.Set("Tailscale-User-Login", login)
		check("login "+login, r, http.StatusUnauthorized)
	}
	r = request("GET", "/api/state")
	r.Header.Del("Tailscale-User-Login")
	check("no identity on the next request", r, http.StatusUnauthorized)
	r.AddCookie(&http.Cookie{Name: "magpie_web_3430", Value: onePortWebKey})
	check("the key still works", r, http.StatusTeapot)
	r = request("GET", "/api/state")
	r.Header.Add("tailscale-user-login", "alice@example.com")
	check("two logins", r, http.StatusUnauthorized)
	r = request("GET", "/")
	r.Header.Set("Tailscale-Funnel-Request", "?1")
	check("Funnel even with a login", r, http.StatusUnauthorized)
	r = request("GET", "/")
	r.RemoteAddr = "100.64.0.7:41234"
	check("direct tailnet peer", r, http.StatusUnauthorized)
	r = request("GET", "/")
	r.Host = "other.example"
	check("another host", r, http.StatusUnauthorized)
	r = request("GET", "/")
	r.Header.Del("X-Forwarded-Proto")
	check("without Serve's HTTPS forwarding", r, http.StatusUnauthorized)
	r = request("GET", "/")
	r.Header.Del("Sec-Fetch-Site")
	check("no fetch metadata", r, http.StatusUnauthorized)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	check("another page's fetch", r, http.StatusUnauthorized)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	check("a link to the page", r, http.StatusTeapot)
	r.URL.Path = "/api/state"
	check("a link to the API", r, http.StatusForbidden)

	prev := served.Swap(gateway.New())
	t.Cleanup(func() { served.Store(prev) })
	key := onePortKey(t)
	check("the login is no gateway key", request("GET", "/v1/models"), http.StatusUnauthorized)
	r = request("GET", "/v1/models")
	r.Header.Set("Authorization", "Bearer "+key)
	check("a gateway key", r, http.StatusOK)

	t.Setenv("MAGPIE_WEB_SIGN_IN", "")
	box, err = webBoxSignIn(web)
	if err != nil {
		t.Fatal(err)
	}
	h = webServed("3430", onePortWebKey, "", box, page)
	check("off by default", request("GET", "/"), http.StatusUnauthorized)
}

func TestTailscaleSignInChecksSettings(t *testing.T) {
	onePortHome(t)
	t.Setenv("MAGPIE_WEB_SIGN_IN", "tailscale")
	t.Setenv("MAGPIE_WEB_KEY", onePortWebKey)
	was := Version
	t.Cleanup(func() { Version = was })
	for _, addr := range []string{"[::1]:3430", "[::]:3430", "100.64.0.7:3430", ""} {
		t.Setenv("MAGPIE_TAILSCALE_ADMINS", "alice@example.com")
		box, err := webBoxSignIn(&Web{Addr: addr})
		want := addr == "[::1]:3430"
		if (err == nil) != want || (box != nil) != want {
			t.Errorf("listener %q: sign-in enabled %v, error %v", addr, box != nil, err)
		}
	}
	for _, c := range []struct{ addr, admins, want string }{
		{"0.0.0.0:0", "alice@example.com", "loopback"},
		{"127.0.0.1:0", "", "MAGPIE_TAILSCALE_ADMINS"},
		{"127.0.0.1:0", "alice@example.com,  ", "MAGPIE_TAILSCALE_ADMINS"},
		{"127.0.0.1:0", "*", "MAGPIE_TAILSCALE_ADMINS"},
	} {
		t.Setenv("MAGPIE_TAILSCALE_ADMINS", c.admins)
		w, err := StartWeb(c.addr, "test")
		if w != nil {
			w.Close()
			t.Fatalf("started with %s, admins %q", c.addr, c.admins)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s, admins %q: got %v, want %s", c.addr, c.admins, err, c.want)
		}
	}
}
