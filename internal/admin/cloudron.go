// Package admin implements the authenticated management plane.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"
)

type Principal struct {
	ID, Name string
	Eligible bool
}
type Authenticate func(*http.Request) (Principal, error)

var denied = errors.New("Cloudron identity not verified")
var validLogin = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")

func Cloudron() (Authenticate, error) {
	ip := net.ParseIP(os.Getenv("CLOUDRON_PROXY_IP"))
	origin, err := url.Parse(os.Getenv("CLOUDRON_SCIM_ORIGIN"))
	token := os.Getenv("CLOUDRON_SCIM_TOKEN")
	// proxyAuth is a required manifest addon. Check the actual proxy peer
	// and SCIM identity on every request, even on builds without a flag.
	if flag := os.Getenv("CLOUDRON_PROXY_AUTH"); (flag != "" && flag != "1") || ip == nil || err != nil || !ip.Equal(net.ParseIP(origin.Hostname())) || origin.Scheme != "http" || origin.Port() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || token == "" {
		return nil, denied
	}
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(r *http.Request) (Principal, error) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		names := r.Header.Values("X-Remote-User")
		if err != nil || !ip.Equal(net.ParseIP(host)) || len(names) != 1 || !validLogin.MatchString(names[0]) {
			return Principal{}, denied
		}
		return lookup(r.Context(), &client, *origin, token, names[0])
	}, nil
}

func lookup(ctx context.Context, client *http.Client, origin url.URL, token, name string) (Principal, error) {
	origin.Path = "/v2/Users"
	origin.RawQuery = url.Values{"filter": {"userName eq \"" + name + "\""}, "count": {"2"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", origin.String(), nil)
	if err != nil {
		return Principal{}, denied
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return Principal{}, denied
	}
	defer resp.Body.Close()
	var list struct {
		TotalResults int
		Resources    []struct {
			ID, UserName string
			Active       bool
			Roles        []struct{ Value string }
		}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if resp.StatusCode != 200 || err != nil || len(data) > 65536 || json.Unmarshal(data, &list) != nil || list.TotalResults != 1 || len(list.Resources) != 1 {
		return Principal{}, denied
	}
	u := list.Resources[0]
	if !u.Active || u.ID == "" || u.UserName != name {
		return Principal{}, denied
	}
	p := Principal{ID: u.ID, Name: name}
	for _, r := range u.Roles {
		if r.Value == "admin" {
			p.Eligible = true
		}
	}
	return p, nil
}
