package admin

import (
	"errors"
	"strings"
	"testing"
)

type syntheticKit struct {
	*testVault
	pending bool
}

func (k *syntheticKit) PendingRecovery() (string, error) {
	if !k.pending {
		return "", errors.New("empty")
	}
	return "synthetic-material", nil
}
func (k *syntheticKit) AcknowledgeRecovery() error { k.pending = false; return nil }
func (k *syntheticKit) Recover(bundle string) error {
	if bundle != "synthetic-file" {
		return errors.New("invalid")
	}
	k.state = "ready"
	return nil
}
func TestRecoveryBoundary(t *testing.T) {
	app, _, v, _ := testApp(t)
	bootstrap(t, app)
	k := &syntheticKit{v, true}
	app.vault = k
	v.state = "recovery-required"
	for _, route := range []string{"pending", "acknowledge", "restore"} {
		expectCode(t, callAPI(app, "viewer", "POST", route, `{"bundle":"synthetic-file"}`, nil), 403)
	}
	state := callAPI(app, "admin", "GET", "state", "", nil)
	if strings.Contains(state.Body.String(), "synthetic-material") || decodeResponse(t, state)["pendingRecovery"] != true {
		t.Fatal("unexpected recovery state")
	}
	expectCode(t, callAPI(app, "admin", "POST", "pending", "{}", nil), 200)
	expectCode(t, callAPI(app, "admin", "POST", "acknowledge", "{}", nil), 200)
	expectCode(t, callAPI(app, "admin", "POST", "pending", "{}", nil), 409)
	expectCode(t, callAPI(app, "admin", "POST", "restore", `{"bundle":"incorrect"}`, nil), 409)
	expectCode(t, callAPI(app, "admin", "POST", "restore", `{"bundle":"synthetic-file"}`, nil), 200)
	expectCode(t, callAPI(app, "admin", "POST", "restore", `{"bundle":"synthetic-file"}`, nil), 409)
}
