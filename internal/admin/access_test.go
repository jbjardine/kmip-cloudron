package admin

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestKMIPAccess(t *testing.T) {
	app, _, _, dir := testApp(t)
	expectCode(t, callAPI(app, "admin", "POST", "bootstrap", "{}", nil), 200)
	post := func(who, body string, want int) {
		t.Helper()
		expectCode(t, callAPI(app, who, "POST", "ipAccess", body, nil), want)
	}
	rules := `{"mode":"restrict","addresses":"192.0.2.7\n::ffff:192.0.2.7\n2001:db8::1"}`
	post("viewer", rules, 403)
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := app.KMIPListener(raw)
	defer ln.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			accepted <- c
		}
	}()
	connect := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	expectAccepted := func() {
		t.Helper()
		select {
		case c := <-accepted:
			t.Cleanup(func() { c.Close() })
		case <-time.After(2 * time.Second):
			t.Fatal("connection not accepted")
		}
	}
	expectClosed := func(c net.Conn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, e := c.Read(make([]byte, 1))
		if n, ok := e.(net.Error); e == nil || ok && n.Timeout() {
			t.Fatal("connection not closed")
		}
	}
	first := connect()
	expectAccepted()
	post("admin", rules, 200)
	expectClosed(first)
	for _, bad := range []string{`{}`, `{"mode":"restrict"}`, `{"mode":"restrict","addresses":"127.0.0.1\ninvalid"}`, `{"mode":"restrict","addresses":"::%eth0"}`, `{"mode":"restrict","addresses":"192.0.2.0/24"}`, `{"mode":"off","addresses":"192.0.2.7"}`} {
		post("admin", bad, 400)
	}
	expectClosed(connect())
	a, e := openAccounts(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	if len(a.Access.Addresses) != 2 || !a.Access.permits(netip.MustParseAddr("::ffff:192.0.2.7")) || !a.Access.permits(netip.MustParseAddr("2001:db8::1")) || a.Access.permits(netip.MustParseAddr("192.0.2.8")) {
		t.Fatal("incorrect restored policy")
	}
	st := decodeResponse(t, callAPI(app, "admin", "GET", "state", "", nil))
	if st["lastPeer"].(map[string]any)["allowed"] != false {
		t.Fatal("missing blocked peer")
	}
	post("admin", `{"mode":"restrict","addresses":"127.0.0.1"}`, 200)
	connect()
	expectAccepted()
	post("admin", `{"mode":"off"}`, 200)
	connect()
	expectAccepted()
}
