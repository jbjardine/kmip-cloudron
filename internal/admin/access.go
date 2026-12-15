package admin

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The zero value preserves the behaviour of existing installations.
type ipPolicy struct {
	Restricted bool         `json:"restricted"`
	Addresses  []netip.Addr `json:"addresses"`
}

func (p ipPolicy) valid() bool {
	if p.Restricted != (len(p.Addresses) > 0) {
		return false
	}
	for _, ip := range p.Addresses {
		if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return false
		}
	}
	return true
}

func parsePolicy(mode, raw string) (ipPolicy, error) {
	invalid := errors.New("Enter one IPv4 or IPv6 address per line. Use individual addresses, not ranges or hostnames.")
	if mode == "off" && raw == "" {
		return ipPolicy{}, nil
	}
	if mode != "restrict" {
		return ipPolicy{}, invalid
	}
	p := ipPolicy{Restricted: true}
	seen := make(map[netip.Addr]bool)
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		ip, err := netip.ParseAddr(line)
		if err != nil || ip.Zone() != "" {
			return ipPolicy{}, invalid
		}
		ip = ip.Unmap()
		if !seen[ip] {
			p.Addresses = append(p.Addresses, ip)
			seen[ip] = true
		}
	}
	if !p.valid() {
		return ipPolicy{}, invalid
	}
	return p, nil
}

func (p ipPolicy) permits(ip netip.Addr) bool {
	return !p.Restricted || slices.Contains(p.Addresses, ip.Unmap())
}

type peerCheck struct {
	IP      string    `json:"ip"`
	Allowed bool      `json:"allowed"`
	Time    time.Time `json:"time"`
}

type filteredListener struct {
	net.Listener
	a *accounts
}

type trackedConn struct {
	net.Conn
	a *accounts
}

// Only the KMIP socket uses this listener. The web console stays reachable.
func (app *App) KMIPListener(l net.Listener) net.Listener {
	return &filteredListener{l, app.accounts}
}

func (l *filteredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			conn.Close()
			continue
		}
		ip := peer.AddrPort().Addr().Unmap()
		a := l.a
		a.Lock()
		allowed := ip.IsValid() && a.Access.permits(ip)
		a.lastPeer = &peerCheck{ip.String(), allowed, time.Now().UTC()}
		if allowed {
			if a.connections == nil {
				a.connections = make(map[*trackedConn]netip.Addr)
			}
			c := &trackedConn{conn, a}
			a.connections[c] = ip
			a.Unlock()
			return c, nil
		}
		a.Unlock()
		conn.Close()
	}
}
func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.a.Lock()
	delete(c.a.connections, c)
	c.a.Unlock()
	return err
}

// Called under the account lock only after the new policy is durable.
func (a *accounts) disconnectDenied() {
	for c, ip := range a.connections {
		if !a.Access.permits(ip) {
			c.Conn.Close()
			delete(a.connections, c)
		}
	}
}
