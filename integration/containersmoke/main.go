// Run only with docker exec in an isolated test container, network=none.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:3007")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/Users" || r.Header.Get("Authorization") != "Bearer synthetic" {
			w.WriteHeader(403)
			return
		}
		io.WriteString(w, `{"totalResults":1,"Resources":[{"id":"test","userName":"test","active":true,"roles":[{"value":"admin"}]}]}`)
	}))
	http.DefaultClient.Timeout = 55 * time.Second
	call := func(path, payload string) map[string]any {
		method := "GET"
		if payload != "" {
			method = "POST"
		}
		req, _ := http.NewRequest(method, "http://127.0.0.1:8080/api/"+path, strings.NewReader(payload))
		req.Header.Set("X-Remote-User", "test")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-KMIP-Request", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		defer resp.Body.Close()
		var o map[string]any
		if json.NewDecoder(resp.Body).Decode(&o) != nil || resp.StatusCode != 200 {
			panic(fmt.Sprintf("%s returned %d", path, resp.StatusCode))
		}
		return o
	}
	for i := 0; i < 60; i++ {
		resp, err := http.Get("http://127.0.0.1:8080/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:5696", time.Second)
	if err == nil {
		c.Close()
	}
	if (err == nil) != (os.Getenv("KMIP_PORT") != "") {
		panic("unexpected KMIP listener state")
	}
	if len(os.Args) > 1 && os.Args[1] == "setup" {
		if call("state", "")["initialized"] != false {
			panic("not fresh")
		}
		if call("bootstrap", "{}")["code"] == nil {
			panic("no code")
		}
		kit, ok := call("setup", `{"mode":"auto"}`)["recovery"].(string)
		if !ok || kit == "" {
			panic("missing recovery")
		}
		if err := os.WriteFile("/run/synthetic-kit", []byte(kit), 0600); err != nil {
			panic(err)
		}
		if call("pending", "{}")["recovery"] == nil {
			panic("missing pending kit")
		}
		call("acknowledge", "{}")
	}
	if len(os.Args) > 1 && os.Args[1] == "restore" {
		if call("state", "")["vault"].(map[string]any)["state"] != "recovery-required" {
			panic("missing recovery prompt")
		}
		kit, err := io.ReadAll(os.Stdin)
		if err != nil || len(kit) == 0 {
			panic("missing synthetic kit")
		}
		body, _ := json.Marshal(map[string]string{"bundle": string(kit)})
		call("restore", string(body))
	}
	for i := 0; i < 35; i++ {
		st := call("state", "")
		if st["initialized"] == true && st["vault"].(map[string]any)["state"] == "ready" {
			fmt.Println("OK: SCIM fixture, active admin and ready OpenBao")
			return
		}
		time.Sleep(time.Second)
	}
	panic("vault did not become ready")
}
