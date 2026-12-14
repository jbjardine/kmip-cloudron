// Package pki manages an experimental, local CA and per-NAS client identities.
// It is not yet a production key-management implementation.
package pki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"syscall"
	"time"
)

var (
	// ErrNotAuthorized is returned for unknown, expired, or revoked credentials.
	ErrNotAuthorized = errors.New("pki: credential is not authorized")
	// ErrIncomplete indicates that initialized state is missing or damaged.
	ErrIncomplete = errors.New("pki: initialized state is incomplete or invalid")
	// ErrCommitUncertain means a change may have reached disk but durability could
	// not be confirmed. Reopen and inspect the state before retrying the change.
	ErrCommitUncertain = errors.New("pki: persistence outcome uncertain")
)

var (
	hexID    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

const (
	stateFile         = "registry.json"
	markerFile        = ".initialized"
	lockFile          = ".registry.lock"
	restoreMarkerFile = ".restore-quarantine-required"
	version           = 1
)

// Certificate contains only public material. The client's private key never
// enters this package: the caller supplies a signed CSR.
type Certificate struct {
	ID   string `json:"id"`
	Cert string `json:"cert"`
	CA   string `json:"ca"`
}

// Device is a public view of one registered identity. LastSeen is intentionally
// empty until an independently verified exchange is recorded by the caller.
type Device struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Status             string `json:"status"`
	Expires            string `json:"expires"`
	LastSeen           string `json:"lastSeen"`
	Fingerprint        string `json:"fingerprint"`
	Pending            bool   `json:"pending"`
	PendingFingerprint string `json:"-"`
	PendingSeen        string `json:"pendingSeen,omitempty"`
}

// Event describes an administrative state change without secret material.
type Event struct {
	Time     string `json:"time"`
	Action   string `json:"action"`
	DeviceID string `json:"deviceId"`
}

type credential struct {
	Cert        string `json:"cert"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKeyFingerprint"`
	Expires     string `json:"expires"`
}

type diskDevice struct {
	Name      string       `json:"name"`
	Revoked   bool         `json:"revoked"`
	Suspended bool         `json:"suspended,omitempty"`
	Active    credential   `json:"active"`
	Pending   *credential  `json:"pending,omitempty"`
	Retired   []credential `json:"retired,omitempty"`
}

type diskState struct {
	Version    int                    `json:"version"`
	Hostname   string                 `json:"hostname"`
	CACert     string                 `json:"caCert"`
	CAKey      string                 `json:"caKey"`
	ServerCert string                 `json:"serverCert"`
	ServerKey  string                 `json:"serverKey"`
	Devices    map[string]*diskDevice `json:"devices"`
	Events     []Event                `json:"events"`
}

// Registry owns the exclusive advisory lock of a private state directory.
// Always call Close before opening the same directory again.
type Registry struct {
	mu     sync.RWMutex
	dir    string
	lock   *os.File
	state  *diskState
	closed bool
	poison bool
}

// Open loads or initializes a registry in dir. Initialization is allowed only
// for a fresh empty directory. Missing initialized state fails closed. Private
// CA and server keys are currently protected by filesystem permissions, not by
// OpenBao; protect the host and encrypt any backups before production use.
func Open(dir, hostname string) (*Registry, error) {
	return open(dir, hostname, false)
}

// OpenForRestore opens an existing valid registry after restoration, changes
// its server hostname only when necessary, and durably quarantines all client
// credentials before returning. It never initializes a missing registry. If a
// restore is interrupted, ordinary Open refuses to serve the registry until
// OpenForRestore successfully completes. Callers must still reconcile NAS
// authorization against independent records before re-enrolling clients.
func OpenForRestore(dir, hostname string) (*Registry, error) {
	return open(dir, hostname, true)
}

func open(dir, hostname string, restore bool) (*Registry, error) {
	hostname, err := normalizeHost(hostname)
	if err != nil || dir == "" {
		return nil, errors.New("pki: state directory and valid hostname are required")
	}
	if !restore {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("pki: create state directory: %w", err)
		}
	}
	info, err := os.Lstat(dir)
	if restore && errors.Is(err, os.ErrNotExist) {
		return nil, ErrIncomplete
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("pki: state directory must be private and not a symlink")
	}
	lockPath := filepath.Join(dir, lockFile)
	if info, e := os.Lstat(lockPath); e == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
		return nil, ErrIncomplete
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("pki: lock state: %w", err)
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("pki: state directory is already in use")
	}
	r := &Registry{dir: dir, lock: lock}
	fail := func(e error) (*Registry, error) { r.Close(); return nil, e }
	if restore {
		// Create before validating restored files so a failed restoration cannot
		// subsequently be opened as an ordinary unquarantined registry.
		if e := requireRestoreQuarantine(dir); e != nil {
			return fail(e)
		}
	} else {
		_, e := os.Lstat(filepath.Join(dir, restoreMarkerFile))
		if e == nil {
			return fail(ErrIncomplete)
		}
		if !errors.Is(e, os.ErrNotExist) {
			return fail(e)
		}
	}

	statePath := filepath.Join(dir, stateFile)
	stateInfo, stateErr := os.Lstat(statePath)
	markerInfo, markerErr := os.Lstat(filepath.Join(dir, markerFile))
	if stateErr != nil && !errors.Is(stateErr, os.ErrNotExist) {
		return fail(stateErr)
	}
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return fail(markerErr)
	}
	if errors.Is(stateErr, os.ErrNotExist) {
		if restore {
			return fail(ErrIncomplete)
		}
		if !errors.Is(markerErr, os.ErrNotExist) {
			return fail(ErrIncomplete)
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			return fail(e)
		}
		for _, entry := range entries {
			if entry.Name() != lockFile {
				return fail(ErrIncomplete)
			}
		}
		if e := createMarker(dir); e != nil {
			return fail(e)
		}
		state, e := initialState(hostname)
		if e != nil {
			return fail(e)
		}
		committed, e := writeState(dir, state)
		if e != nil {
			if committed {
				return fail(ErrCommitUncertain)
			}
			return fail(e)
		}
		r.state = state
		return r, nil
	}
	if markerErr != nil || !markerInfo.Mode().IsRegular() || markerInfo.Mode().Perm()&0077 != 0 ||
		!stateInfo.Mode().IsRegular() || stateInfo.Mode().Perm()&0077 != 0 {
		return fail(ErrIncomplete)
	}
	contents, err := os.ReadFile(statePath)
	if err != nil {
		return fail(err)
	}
	var state diskState
	dec := json.NewDecoder(bytes.NewReader(contents))
	dec.DisallowUnknownFields()
	if dec.Decode(&state) != nil || dec.Decode(new(any)) != io.EOF {
		return fail(ErrIncomplete)
	}
	if err = validateState(&state); err != nil {
		return fail(ErrIncomplete)
	}
	if !restore && state.Hostname != hostname {
		return fail(errors.New("pki: hostname differs from initialized registry"))
	}
	if restore {
		if state.Hostname != hostname {
			cert, key, e := newServerCertificate(hostname, state.CACert, state.CAKey)
			if e != nil {
				return fail(e)
			}
			state.Hostname, state.ServerCert, state.ServerKey = hostname, cert, key
		}
		quarantine(&state)
		state.Events = append(state.Events, Event{Time: timestamp(time.Now()), Action: "restore_quarantined"})
		if err = validateState(&state); err != nil {
			return fail(ErrIncomplete)
		}
		committed, e := writeState(dir, &state)
		if e != nil {
			if committed {
				return fail(ErrCommitUncertain)
			}
			return fail(e)
		}
		if e = completeRestoreQuarantine(dir); e != nil {
			return fail(ErrCommitUncertain)
		}
	}
	r.state = &state
	return r, nil
}

// Close releases the registry lock. It is safe to call more than once.
func (r *Registry) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.lock == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(r.lock.Fd()), syscall.LOCK_UN)
	closeErr := r.lock.Close()
	return errors.Join(unlockErr, closeErr)
}

// TLSConfig uses the latest committed server identity even without SNI.
// The static certificate list must stay empty for Go to call GetCertificate
// when a client connects to an IP address. Require CA-verified client
// certificates. Per-device authorization must also be enforced with Resolve
// for every request, including requests on already established connections.
func (r *Registry) TLSConfig() *tls.Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.poison || r.state == nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(r.state.CACert)) {
		return nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			r.mu.RLock()
			defer r.mu.RUnlock()
			if err := r.usable(); err != nil {
				return nil, err
			}
			pair, err := tls.X509KeyPair([]byte(r.state.ServerCert), []byte(r.state.ServerKey))
			if err != nil {
				return nil, ErrIncomplete
			}
			return &pair, nil
		},
		ClientCAs:              pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(connection tls.ConnectionState) error {
			if len(connection.VerifiedChains) == 0 || len(connection.PeerCertificates) == 0 {
				return ErrNotAuthorized
			}
			_, err := r.Resolve(certFingerprint(connection.PeerCertificates[0].Raw))
			return err
		},
	}
}

const RenewalWindow = 30 * 24 * time.Hour

// RenewServer replaces only the server leaf and its key. A short-lived CA
// cannot extend a leaf that already expires with it.
func (r *Registry) RenewServer(now time.Time, manual bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.usable(); err != nil {
		return false, err
	}
	server, ca := r.serviceExpiry()
	if server.IsZero() || ca.IsZero() {
		return false, ErrIncomplete
	}
	now = now.UTC().Truncate(time.Second)
	if !manual && server.After(now.Add(RenewalWindow)) {
		return false, nil
	}
	if !ca.After(server) || !ca.After(now) {
		return false, errors.New("pki: renew the certificate authority first")
	}
	if !now.AddDate(1, 0, 0).After(server) {
		return false, nil
	}
	next, err := cloneState(r.state)
	if err != nil {
		return false, err
	}
	next.ServerCert, next.ServerKey, err = serverCertificateAt(next.Hostname, next.CACert, next.CAKey, now)
	if err != nil {
		return false, err
	}
	next.Events = append(next.Events, Event{Time: timestamp(now), Action: "server_certificate_renewed"})
	if err = r.commit(next); err != nil {
		return false, err
	}
	return true, nil
}

// ServiceExpiry exposes public expiration dates only.
func (r *Registry) ServiceExpiry() (server, authority time.Time) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.serviceExpiry()
}

func (r *Registry) serviceExpiry() (server, authority time.Time) {
	if r.usable() != nil {
		return
	}
	expiry := func(value string) time.Time {
		block, err := onePEM(value, "CERTIFICATE")
		if err != nil {
			return time.Time{}
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}
		}
		return cert.NotAfter
	}
	return expiry(r.state.ServerCert), expiry(r.state.CACert)
}

// CA returns the public PEM CA certificate, never the CA private key.
func (r *Registry) CA() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.poison || r.state == nil {
		return ""
	}
	return r.state.CACert
}

// Issue signs a client CSR. An empty id registers a new NAS. Supplying an
// existing id begins a two-phase rotation; the old and new certificates both
// resolve to the same owner until Confirm is called.
func (r *Registry) Issue(id, name, csrPEM string) (Certificate, error) {
	return r.issue(id, name, csrPEM, false)
}

// Reenroll starts recovery of a previously revoked device with a new key. The
// caller must explicitly verify the device out of band and authorize this
// administrative operation. The old certificate stays denied; only the new
// pending certificate can connect until Confirm completes the transition.
func (r *Registry) Reenroll(id, csrPEM string) (Certificate, error) {
	if !hexID.MatchString(id) {
		return Certificate{}, errors.New("pki: invalid device id")
	}
	return r.issue(id, "", csrPEM, true)
}

func (r *Registry) issue(id, name, csrPEM string, reenroll bool) (Certificate, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return Certificate{}, err
	}
	if err = validateName(name); err != nil {
		return Certificate{}, err
	}
	pubHash, err := publicKeyFingerprint(csr.PublicKey)
	if err != nil {
		return Certificate{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.usable(); err != nil {
		return Certificate{}, err
	}
	if id == "" && name == "" {
		return Certificate{}, errors.New("pki: device name required")
	}
	if id != "" && !hexID.MatchString(id) {
		return Certificate{}, errors.New("pki: invalid device id")
	}
	state, err := cloneState(r.state)
	if err != nil {
		return Certificate{}, err
	}
	var dev *diskDevice
	if id != "" {
		dev = state.Devices[id]
		if dev == nil || (dev.Revoked && !reenroll) {
			return Certificate{}, ErrNotAuthorized
		}
		if reenroll && !dev.Revoked {
			return Certificate{}, errors.New("pki: device is not revoked")
		}
		if reenroll || dev.Suspended {
			all := append([]credential{dev.Active}, dev.Retired...)
			if dev.Pending != nil {
				all = append(all, *dev.Pending)
			}
			for _, c := range all {
				if c.PublicKey == pubHash {
					return Certificate{}, errors.New("pki: re-enrollment requires a new client key")
				}
			}
		}
		if reenroll {
			if dev.Pending != nil {
				dev.Retired = append(dev.Retired, *dev.Pending)
				dev.Pending = nil
			}
			dev.Revoked = false
			dev.Suspended = true
		}
		if dev.Pending != nil {
			return Certificate{}, errors.New("pki: rotation already pending")
		}
		if name != "" && name != dev.Name {
			return Certificate{}, errors.New("pki: rotation cannot rename a device")
		}
	} else {
		for {
			id, err = randomID()
			if err != nil {
				return Certificate{}, err
			}
			if state.Devices[id] == nil {
				break
			}
		}
		dev = &diskDevice{Name: name}
	}
	for otherID, other := range state.Devices {
		if otherID == id {
			continue
		}
		all := append([]credential{other.Active}, other.Retired...)
		if other.Pending != nil {
			all = append(all, *other.Pending)
		}
		for _, c := range all {
			if c.PublicKey == pubHash {
				return Certificate{}, errors.New("pki: client key is already associated with another device")
			}
		}
	}
	cert, err := signClient(state, id, csr, pubHash)
	if err != nil {
		return Certificate{}, err
	}
	action := "device_enrolled"
	if state.Devices[id] == nil {
		dev.Active = cert
		state.Devices[id] = dev
	} else {
		dev.Pending = &cert
		action = "certificate_rotation_started"
		if reenroll {
			action = "device_reenrollment_started"
		}
	}
	state.Events = append(state.Events, Event{Time: timestamp(time.Now()), Action: action, DeviceID: id})
	if err := r.commit(state); err != nil {
		return Certificate{}, err
	}
	return Certificate{ID: id, Cert: cert.Cert, CA: state.CACert}, nil
}

// Confirm completes a pending rotation. The caller must obtain explicit
// confirmation that the NAS can unlock with the new certificate. This method
// does not itself prove a DSM unlock.
func (r *Registry) Confirm(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.usable(); err != nil {
		return err
	}
	state, err := cloneState(r.state)
	if err != nil {
		return err
	}
	dev := state.Devices[id]
	if dev == nil || dev.Revoked {
		return ErrNotAuthorized
	}
	if dev.Pending == nil {
		return errors.New("pki: no rotation pending")
	}
	if !credentialValid(*dev.Pending, time.Now()) {
		return errors.New("pki: pending certificate is not valid")
	}
	dev.Retired = append(dev.Retired, dev.Active)
	dev.Active = *dev.Pending
	dev.Pending = nil
	dev.Suspended = false
	state.Events = append(state.Events, Event{Time: timestamp(time.Now()), Action: "certificate_rotation_confirmed", DeviceID: id})
	return r.commit(state)
}

// Revoke immediately denies all credentials of one NAS without deleting its
// stored data. Requests already past Resolve may still finish; callers should
// additionally close the device's active network connections.
func (r *Registry) Revoke(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.usable(); err != nil {
		return err
	}
	state, err := cloneState(r.state)
	if err != nil {
		return err
	}
	dev := state.Devices[id]
	if dev == nil {
		return ErrNotAuthorized
	}
	if dev.Revoked {
		return nil
	}
	dev.Revoked = true
	state.Events = append(state.Events, Event{Time: timestamp(time.Now()), Action: "device_revoked", DeviceID: id})
	return r.commit(state)
}

// SuspendAll quarantines a restored registry before network service resumes.
// A backup cannot prove whether devices were revoked after its creation, so a
// trusted administrator must reconcile each identity against independent
// records and re-enroll it with a new CSR. Issue on the suspended ID makes
// only the new pending certificate usable; Confirm retires the old certificate
// and completes re-enrollment. No old certificate or secret is deleted.
// A restored application MUST call this on every restore before serving KMIP.
func (r *Registry) SuspendAll() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.usable(); err != nil {
		return err
	}
	state, err := cloneState(r.state)
	if err != nil {
		return err
	}
	changed := quarantine(state)
	if !changed {
		return nil
	}
	state.Events = append(state.Events, Event{Time: timestamp(time.Now()), Action: "restore_quarantined"})
	return r.commit(state)
}

// quarantine clears pending credentials as well as suspending active ones.
// Revoked devices remain revoked and cannot be enrolled by ordinary Issue.
func quarantine(state *diskState) bool {
	changed := false
	for _, d := range state.Devices {
		if !d.Revoked && !d.Suspended {
			d.Suspended = true
			changed = true
		}
		if d.Pending != nil {
			d.Retired = append(d.Retired, *d.Pending)
			d.Pending = nil
			changed = true
		}
	}
	return changed
}

// Resolve maps a verified peer's SHA-256 leaf fingerprint to its stable NAS
// identity. Unknown, retired, expired, and revoked credentials are denied.
func (r *Registry) Resolve(fingerprint string) (string, error) {
	if !hexID.MatchString(fingerprint) {
		return "", ErrNotAuthorized
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.usable(); err != nil {
		return "", err
	}
	now := time.Now()
	for id, dev := range r.state.Devices {
		if dev.Revoked {
			continue
		}
		if !dev.Suspended && dev.Active.Fingerprint == fingerprint && credentialValid(dev.Active, now) {
			return id, nil
		}
		if dev.Pending != nil && dev.Pending.Fingerprint == fingerprint && credentialValid(*dev.Pending, now) {
			return id, nil
		}
	}
	return "", ErrNotAuthorized
}

// Devices returns copies of public device metadata, ordered by name then id.
func (r *Registry) Devices() []Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.usable() != nil {
		return nil
	}
	result := make([]Device, 0, len(r.state.Devices))
	for id, d := range r.state.Devices {
		status := "active"
		if d.Suspended {
			status = "suspended"
		}
		if d.Revoked {
			status = "revoked"
		}
		result = append(result, Device{ID: id, Name: d.Name, Status: status, Expires: d.Active.Expires, Fingerprint: d.Active.Fingerprint, Pending: d.Pending != nil})
		if d.Pending != nil {
			result[len(result)-1].PendingFingerprint = d.Pending.Fingerprint
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name == result[j].Name {
			return result[i].ID < result[j].ID
		}
		return result[i].Name < result[j].Name
	})
	return result
}

// Events returns administrative changes without certificates or secret values.
func (r *Registry) Events() []Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.usable() != nil {
		return nil
	}
	return append([]Event(nil), r.state.Events...)
}

func (r *Registry) usable() error {
	if r == nil || r.closed || r.state == nil {
		return errors.New("pki: registry is closed")
	}
	if r.poison {
		return ErrCommitUncertain
	}
	return nil
}

func (r *Registry) commit(state *diskState) error {
	if err := validateState(state); err != nil {
		return ErrIncomplete
	}
	committed, err := writeState(r.dir, state)
	if committed {
		r.state = state
	}
	if err != nil {
		if committed {
			r.poison = true
			return ErrCommitUncertain
		}
		return fmt.Errorf("pki: persist state: %w", err)
	}
	return nil
}
