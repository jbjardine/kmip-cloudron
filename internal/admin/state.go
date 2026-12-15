package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type user struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}
type event struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	Actor  string `json:"actor"`
	Result string `json:"result"`
}
type record struct {
	Access              ipPolicy
	ManualServerRenewal bool
	Alerts              alertSettings
	MissingKey          bool
	Users               map[string]user
	Recovery            string
	Events              []event
}

type accounts struct {
	connections map[*trackedConn]netip.Addr
	lastPeer    *peerCheck
	sync.Mutex
	file string
	record
}

func Initialize(dir string) error {
	_, err := openAccounts(dir, true)
	return err
}

func openAccounts(dir string, fresh bool) (*accounts, error) {
	a := &accounts{file: filepath.Join(dir, "accounts.json")}
	data, err := os.ReadFile(a.file)
	if errors.Is(err, os.ErrNotExist) && fresh {
		a.Users = make(map[string]user)
		return a, a.save(a.record)
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &a.record) != nil || a.Users == nil || !a.Access.valid() {
		return nil, errors.New("invalid account state")
	}
	if a.Recovery != "" {
		digest, err := hex.DecodeString(a.Recovery)
		if err != nil || len(digest) != 32 {
			return nil, errors.New("invalid recovery state")
		}
	}
	for k, u := range a.Users {
		if k != u.ID || k == "" || (u.Role != "none" && u.Role != "observer" && u.Role != "admin") || (u.Role != "none" && a.Recovery == "") {
			return nil, errors.New("invalid user state")
		}
	}
	return a, nil
}

func (a *accounts) save(next record) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(a.file), ".accounts-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), a.file); err != nil {
		return err
	}
	a.record = next
	return nil
}

func (a *accounts) ensure(p Principal) (user, error) {
	u, found := a.Users[p.ID]
	if found && u.Name == p.Name {
		return u, nil
	}
	if !found {
		u = user{ID: p.ID, Role: "none"}
	}
	u.Name = p.Name
	next := a.copy()
	next.Users[p.ID] = u
	return u, a.save(next)
}

func (a *accounts) copy() record {
	next := a.record
	next.Users = make(map[string]user, len(a.Users))
	for k, v := range a.Users {
		next.Users[k] = v
	}
	return next
}

func (r *record) log(actor, action, result string) {
	r.Events = append([]event{{time.Now().UTC().Format(time.RFC3339), action, actor, result}}, r.Events...)
	if len(r.Events) > 200 {
		r.Events = r.Events[:200]
	}
}

func digest(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// Called while holding the account lock. A lost-access recovery replaces prior
// administrative grants, so an unavailable account cannot reclaim access later.
func (a *accounts) claim(p Principal, action, code string) (string, error) {
	if !p.Eligible {
		return "", denied
	}
	next := a.copy()
	switch action {
	case "bootstrap":
		if next.Recovery != "" {
			return "", denied
		}
	case "recover":
		if next.Recovery == "" || subtle.ConstantTimeCompare([]byte(digest(code)), []byte(next.Recovery)) != 1 {
			return "", denied
		}
		next.Alerts = alertSettings{}
		for id, u := range next.Users {
			if u.Role == "admin" {
				u.Role = "none"
				next.Users[id] = u
			}
		}
	default:
		return "", denied
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	replacement := base64.RawURLEncoding.EncodeToString(raw[:])
	next.Recovery = digest(replacement)
	next.Users[p.ID] = user{p.ID, p.Name, "admin"}
	next.log(p.Name, action, "success")
	if err := a.save(next); err != nil {
		return "", err
	}
	return replacement, nil
}

func (a *accounts) assign(actor, id, role string) error {
	u, exists := a.Users[id]
	if !exists || (role != "admin" && role != "observer" && role != "none") {
		return denied
	}
	if u.Role == "admin" && role != "admin" {
		other := false
		for k, v := range a.Users {
			if k != id && v.Role == "admin" {
				other = true
			}
		}
		if !other {
			return denied
		}
	}
	next := a.copy()
	u.Role = role
	next.Users[id] = u
	next.log(actor, "Role change: "+u.Name, role)
	return a.save(next)
}
