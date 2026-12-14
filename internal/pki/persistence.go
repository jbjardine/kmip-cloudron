package pki

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const restoreMarkerContents = "KMIP restore quarantine required\n"

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Marker is written and synced before first creation. If initialization fails
// or state is later lost, the next Open cannot silently create a new CA.
func createMarker(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, markerFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("pki: initialize marker: %w", err)
	}
	if _, err = f.WriteString("KMIP registry initialized\n"); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// An interrupted or uncertain restore must not be opened by the normal path.
// An existing valid marker represents a retry, never a new registry.
func requireRestoreQuarantine(dir string) error {
	path := filepath.Join(dir, restoreMarkerFile)
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return ErrIncomplete
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil || string(data) != restoreMarkerContents {
			return ErrIncomplete
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("pki: initialize restore quarantine: %w", err)
	}
	if _, err = f.WriteString(restoreMarkerContents); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

func completeRestoreQuarantine(dir string) error {
	if err := os.Remove(filepath.Join(dir, restoreMarkerFile)); err != nil {
		return err
	}
	return syncDir(dir)
}

// The state, CA and server credentials form one transaction. committed is
// true after rename, including when directory sync subsequently fails.
func writeState(dir string, state *diskState) (committed bool, err error) {
	data, err := json.Marshal(state)
	if err != nil {
		return false, err
	}
	f, err := os.CreateTemp(dir, ".registry-*.tmp")
	if err != nil {
		return false, err
	}
	path := f.Name()
	defer os.Remove(path)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return false, err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return false, err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(path, filepath.Join(dir, stateFile)); err != nil {
		return false, err
	}
	if err = syncDir(dir); err != nil {
		return true, err
	}
	return true, nil
}

func cloneState(state *diskState) (*diskState, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	var copy diskState
	if err := json.Unmarshal(data, &copy); err != nil {
		return nil, err
	}
	return &copy, nil
}
