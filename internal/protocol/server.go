// Package protocol implements a limited, experimental KMIP endpoint.
// It supports a small synthetic-test subset and is not qualified for production.
package protocol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"sort"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmipserver"
	"github.com/ovh/kmip-go/payloads"
)

// Store persists opaque JSON envelopes, partitioned by an authorized NAS ID
// expressed as 64 lower-case hexadecimal characters. Implementations must make
// Put create-only, enforce owner isolation, and return fs.ErrNotExist for absent
// objects. Locate with an empty name lists all objects belonging to that owner.
//
// ServeAuthorized resolves certificate fingerprints into these stable IDs. The
// test-only Serve compatibility entry point instead uses the fingerprint itself.
type Store interface {
	Put(ctx context.Context, owner, id, name string, data []byte) error
	Get(ctx context.Context, owner, id string) ([]byte, error)
	Locate(ctx context.Context, owner, name string) ([]string, error)
}

// MutableStore provides an atomic compare-and-swap for lifecycle metadata.
// Update must succeed only when the current opaque data equals before and must
// atomically update both the opaque data and the name used by Locate. The
// expected value comparison is mandatory even if the backend supports versions.
type MutableStore interface {
	Update(ctx context.Context, owner, id string, before, after []byte, name string) error
}

// secretEnvelope is the versioned representation persisted by Store. Enum values
// are explicitly stored as integers; Value is base64 encoded by encoding/json.
type secretEnvelope struct {
	Version        int        `json:"version"`
	SecretDataType uint32     `json:"secret_data_type"`
	KeyFormatType  uint32     `json:"key_format_type"`
	Value          []byte     `json:"value"`
	Name           string     `json:"name,omitempty"`
	State          uint32     `json:"state,omitempty"`
	InitialDate    *time.Time `json:"initial_date,omitempty"`
	ActivationDate *time.Time `json:"activation_date,omitempty"`
}

type server struct {
	store   Store
	resolve func(string) (string, error)
}

type authorizedOwnerKey struct{}

// Serve wraps a plain TCP listener in mutual TLS and serves the experimental
// Register, Get, Locate and DiscoverVersions subset. A trusted CA is required;
// operators must use a dedicated client CA and restrict network access. The
// CA-only admission model is not a production client authorization system.
func Serve(listener net.Listener, config *tls.Config, store Store) error {
	return serve(listener, config, store, func(fingerprint string) (string, error) {
		return fingerprint, nil
	})
}

// ServeAuthorized serves the experimental KMIP subset using verified mTLS.
// resolve receives the SHA-256 fingerprint of the authenticated leaf certificate
// as 64 lower-case hex characters. It must return a stable NAS ID of the same
// format, or an error for an unknown, revoked, or unavailable identity. It is
// invoked on connection and on every batch item, including DiscoverVersions.
// It must be concurrency-safe, read current revocations, and preserve a NAS ID
// across certificate renewal. Errors and malformed IDs are denied without
// exposing the resolver's diagnostic details.
//
// A request authorized immediately before a concurrent revocation may already be
// in flight. Subsequent requests on an existing TLS session are denied, but this
// interface does not cancel in-flight storage calls or actively close sessions.
func ServeAuthorized(listener net.Listener, config *tls.Config, store Store, resolve func(string) (string, error)) error {
	if resolve == nil {
		return errors.New("protocol: identity resolver is required")
	}
	return serve(listener, config, store, resolve)
}

func serve(listener net.Listener, config *tls.Config, store Store, resolve func(string) (string, error)) error {
	if listener == nil || config == nil || store == nil {
		return errors.New("protocol: listener, TLS configuration and store are required")
	}
	if config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		return errors.New("protocol: verified mutual TLS with client CAs is required")
	}
	if len(config.Certificates) == 0 && config.GetCertificate == nil && config.GetConfigForClient == nil {
		return errors.New("protocol: server certificate is required")
	}
	// A dynamically returned config could bypass the client authentication check.
	if config.GetConfigForClient != nil {
		return errors.New("protocol: dynamic TLS configuration is not supported")
	}
	cfg := config.Clone()
	if cfg.MinVersion == 0 || cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	// Require a fresh certificate handshake on reconnect.
	cfg.SessionTicketsDisabled = true

	h := &server{store: store, resolve: resolve}
	mux := kmipserver.NewBatchExecutor()
	mux.BatchItemUse(h.authorizeItem)
	mux.Route(kmip.OperationQuery, kmipserver.HandleFunc(h.query))
	mux.Route(kmip.OperationRegister, kmipserver.HandleFunc(h.register))
	mux.Route(kmip.OperationGet, kmipserver.HandleFunc(h.get))
	mux.Route(kmip.OperationLocate, kmipserver.HandleFunc(h.locate))
	mux.Route(kmip.OperationActivate, kmipserver.HandleFunc(h.activate))
	mux.Route(kmip.OperationModifyAttribute, kmipserver.HandleFunc(h.modifyAttribute))
	mux.Route(kmip.OperationGetAttributes, kmipserver.HandleFunc(h.getAttributes))
	// Return an actual response payload. The library's default handler currently
	// returns a request-shaped value for DiscoverVersions.
	mux.Route(kmip.OperationDiscoverVersions, kmipserver.HandleFunc(discover))
	srv := kmipserver.NewServer(tls.NewListener(listener, cfg), mux).WithConnectHook(func(ctx context.Context) (context.Context, error) {
		_, err := h.resolveOwner(ctx)
		return ctx, err
	})
	defer srv.Shutdown()
	err := srv.Serve()
	if errors.Is(err, kmipserver.ErrShutdown) {
		return nil
	}
	return err
}

func fingerprintFromContext(ctx context.Context) (string, error) {
	state := kmipserver.TLSConnectionState(ctx)
	if state == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return "", kmipserver.ErrPermissionDenied
	}
	leaf := state.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "", kmipserver.ErrPermissionDenied
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func validOwnerID(id string) bool {
	if len(id) != sha256.Size*2 {
		return false
	}
	for _, c := range id {
		if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *server) resolveOwner(ctx context.Context) (owner string, err error) {
	// An identity backend must never be able to crash the listener or disclose
	// its panic text to the caller. A failed check is always denied.
	defer func() {
		if recover() != nil {
			owner, err = "", kmipserver.ErrPermissionDenied
		}
	}()
	fingerprint, err := fingerprintFromContext(ctx)
	if err != nil {
		return "", kmipserver.ErrPermissionDenied
	}
	owner, err = s.resolve(fingerprint)
	if err != nil || !validOwnerID(owner) {
		return "", kmipserver.ErrPermissionDenied
	}
	return owner, nil
}

func (s *server) authorizeItem(next kmipserver.BatchItemNext, ctx context.Context, item *kmip.RequestBatchItem) (*kmip.ResponseBatchItem, error) {
	owner, err := s.resolveOwner(ctx)
	if err != nil {
		return &kmip.ResponseBatchItem{Operation: item.Operation, UniqueBatchItemID: item.UniqueBatchItemID}, kmipserver.ErrPermissionDenied
	}
	return next(context.WithValue(ctx, authorizedOwnerKey{}, owner), item)
}

func ownerFromContext(ctx context.Context) (string, error) {
	owner, ok := ctx.Value(authorizedOwnerKey{}).(string)
	if !ok || !validOwnerID(owner) {
		return "", kmipserver.ErrPermissionDenied
	}
	return owner, nil
}

func newID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	s := hex.EncodeToString(id[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}

func internalError() error {
	return kmipserver.Errorf(kmip.ResultReasonGeneralFailure, "Storage operation failed")
}

func validSecretType(t kmip.SecretDataType) bool {
	return t == kmip.SecretDataTypePassword || t == kmip.SecretDataTypeSeed
}

func validFormat(t kmip.KeyFormatType) bool {
	return t == kmip.KeyFormatTypeRaw || t == kmip.KeyFormatTypeOpaque
}

// parseName supports the ordinary Name attribute only; rejecting other
// attributes avoids silently accepting policies that this prototype cannot enforce.
func parseName(attrs []kmip.Attribute) (string, error) {
	var name string
	seen := false
	for _, a := range attrs {
		if a.AttributeName != kmip.AttributeNameName || seen {
			return "", kmipserver.ErrFeatureNotSupported
		}
		n, ok := a.AttributeValue.(kmip.Name)
		if !ok || n.NameType != kmip.NameTypeUninterpretedTextString || n.NameValue == "" {
			return "", kmipserver.ErrInvalidField
		}
		seen, name = true, n.NameValue
	}
	return name, nil
}

// registrationName accepts the default KMIP owner-only policy alongside a
// single Name. Other policies are rejected; they cannot be silently ignored.
func registrationName(attrs []kmip.Attribute) (string, error) {
	var names []kmip.Attribute
	seenPolicy := false
	for _, a := range attrs {
		switch a.AttributeName {
		case kmip.AttributeNameName:
			names = append(names, a)
		case kmip.AttributeNameOperationPolicyName:
			policy, ok := a.AttributeValue.(string)
			if seenPolicy || !ok || policy != "default" || (a.AttributeIndex != nil && *a.AttributeIndex != 0) {
				return "", kmipserver.ErrFeatureNotSupported
			}
			seenPolicy = true
		default:
			return "", kmipserver.ErrFeatureNotSupported
		}
	}
	return parseName(names)
}

func (s *server) register(ctx context.Context, req *payloads.RegisterRequestPayload) (*payloads.RegisterResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || req.ObjectType != kmip.ObjectTypeSecretData {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	secret, ok := req.Object.(*kmip.SecretData)
	if !ok || secret == nil || !validSecretType(secret.SecretDataType) || !validFormat(secret.KeyBlock.KeyFormatType) {
		return nil, kmipserver.ErrInvalidField
	}
	kb := secret.KeyBlock
	if kb.KeyWrappingData != nil || kb.KeyCompressionType != 0 || kb.CryptographicAlgorithm != 0 || kb.CryptographicLength != 0 || kb.KeyValue == nil || kb.KeyValue.Wrapped != nil || kb.KeyValue.Plain == nil || len(kb.KeyValue.Plain.Attribute) != 0 || len(req.TemplateAttribute.Name) != 0 {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	name, err := registrationName(req.TemplateAttribute.Attribute)
	if err != nil {
		return nil, err
	}
	value, err := secret.Data()
	if err != nil {
		return nil, kmipserver.ErrInvalidField
	}
	id, err := newID()
	if err != nil {
		return nil, internalError()
	}
	initialDate := time.Now().UTC().Truncate(time.Second)
	data, err := json.Marshal(secretEnvelope{Version: 2, SecretDataType: uint32(secret.SecretDataType), KeyFormatType: uint32(kb.KeyFormatType), Value: value, Name: name, State: uint32(kmip.StatePreActive), InitialDate: &initialDate})
	if err != nil {
		return nil, internalError()
	}
	if err = s.store.Put(ctx, owner, id, name, data); err != nil {
		return nil, internalError()
	}
	kmipserver.SetIdPlaceholder(ctx, id)
	return &payloads.RegisterResponsePayload{UniqueIdentifier: id}, nil
}

func (s *server) get(ctx context.Context, req *payloads.GetRequestPayload) (*payloads.GetResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	if req.KeyWrappingSpecification != nil || req.KeyCompressionType != 0 || (req.KeyWrapType != 0 && req.KeyWrapType != kmip.NotWrapped && req.KeyWrapType != kmip.AsRegistered) {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	id, err := kmipserver.GetIdOrPlaceholder(ctx, req.UniqueIdentifier)
	if err != nil {
		return nil, kmipserver.ErrMissingData
	}
	_, e, err := s.readEnvelope(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	format := kmip.KeyFormatType(e.KeyFormatType)
	if req.KeyFormatType != 0 && req.KeyFormatType != format {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	value := e.Value
	kmipserver.SetIdPlaceholder(ctx, id)
	return &payloads.GetResponsePayload{ObjectType: kmip.ObjectTypeSecretData, UniqueIdentifier: id, Object: &kmip.SecretData{SecretDataType: kmip.SecretDataType(e.SecretDataType), KeyBlock: kmip.KeyBlock{KeyFormatType: format, KeyValue: &kmip.KeyValue{Plain: &kmip.PlainKeyValue{KeyMaterial: kmip.KeyMaterial{Bytes: &value}}}}}}, nil
}

func (s *server) readEnvelope(ctx context.Context, owner, id string) ([]byte, secretEnvelope, error) {
	data, err := s.store.Get(ctx, owner, id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, secretEnvelope{}, kmipserver.ErrItemNotFound
	}
	if err != nil {
		return nil, secretEnvelope{}, internalError()
	}
	var e secretEnvelope
	if err := json.Unmarshal(data, &e); err != nil || (e.Version != 1 && e.Version != 2) || e.Value == nil || !validSecretType(kmip.SecretDataType(e.SecretDataType)) || !validFormat(kmip.KeyFormatType(e.KeyFormatType)) {
		return nil, secretEnvelope{}, internalError()
	}
	if e.Version == 2 {
		switch kmip.State(e.State) {
		case kmip.StatePreActive:
			if e.InitialDate == nil || e.ActivationDate != nil {
				return nil, secretEnvelope{}, internalError()
			}
		case kmip.StateActive:
			if e.InitialDate == nil || e.ActivationDate == nil || e.ActivationDate.Before(*e.InitialDate) {
				return nil, secretEnvelope{}, internalError()
			}
		default:
			return nil, secretEnvelope{}, internalError()
		}
	}
	return data, e, nil
}

func (s *server) updateEnvelope(ctx context.Context, owner, id string, before []byte, e secretEnvelope) error {
	store, ok := s.store.(MutableStore)
	if !ok {
		return kmipserver.ErrFeatureNotSupported
	}
	after, err := json.Marshal(e)
	if err != nil {
		return internalError()
	}
	if err := store.Update(ctx, owner, id, before, after, e.Name); err != nil {
		return internalError()
	}
	return nil
}

func (s *server) activate(ctx context.Context, req *payloads.ActivateRequestPayload) (*payloads.ActivateResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	id, err := kmipserver.GetIdOrPlaceholder(ctx, req.UniqueIdentifier)
	if err != nil {
		return nil, kmipserver.ErrMissingData
	}
	before, e, err := s.readEnvelope(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	// Legacy v1 records have no reliable stored state or name. Never infer them.
	if e.Version != 2 {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	if kmip.State(e.State) != kmip.StatePreActive {
		return nil, kmipserver.Errorf(kmip.ResultReasonIllegalOperation, "Object is not Pre-Active")
	}
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(*e.InitialDate) {
		return nil, internalError()
	}
	e.State, e.ActivationDate = uint32(kmip.StateActive), &now
	if err := s.updateEnvelope(ctx, owner, id, before, e); err != nil {
		return nil, err
	}
	kmipserver.SetIdPlaceholder(ctx, id)
	return &payloads.ActivateResponsePayload{UniqueIdentifier: id}, nil
}

func (s *server) modifyAttribute(ctx context.Context, req *payloads.ModifyAttributeRequestPayload) (*payloads.ModifyAttributeResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	a := req.Attribute
	if a.AttributeName != kmip.AttributeNameName {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	if a.AttributeIndex != nil && *a.AttributeIndex != 0 {
		return nil, kmipserver.ErrInvalidField
	}
	name, err := parseName([]kmip.Attribute{a})
	if err != nil {
		return nil, err
	}
	id, err := kmipserver.GetIdOrPlaceholder(ctx, req.UniqueIdentifier)
	if err != nil {
		return nil, kmipserver.ErrMissingData
	}
	before, e, err := s.readEnvelope(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	if e.Version != 2 {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	// ModifyAttribute may only change an existing attribute. It must not be used
	// to add a Name that was absent at registration.
	if e.Name == "" {
		return nil, kmipserver.ErrItemNotFound
	}
	e.Name = name
	if err := s.updateEnvelope(ctx, owner, id, before, e); err != nil {
		return nil, err
	}
	kmipserver.SetIdPlaceholder(ctx, id)
	return &payloads.ModifyAttributeResponsePayload{UniqueIdentifier: id, Attribute: a}, nil
}

func (s *server) getAttributes(ctx context.Context, req *payloads.GetAttributesRequestPayload) (*payloads.GetAttributesResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	id, err := kmipserver.GetIdOrPlaceholder(ctx, req.UniqueIdentifier)
	if err != nil {
		return nil, kmipserver.ErrMissingData
	}
	_, e, err := s.readEnvelope(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	if e.Version != 2 {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	names := req.AttributeName
	if len(names) == 0 {
		names = []kmip.AttributeName{kmip.AttributeNameUniqueIdentifier, kmip.AttributeNameName, kmip.AttributeNameObjectType, kmip.AttributeNameState, kmip.AttributeNameOperationPolicyName, kmip.AttributeNameInitialDate, kmip.AttributeNameActivationDate}
	}
	seen := make(map[kmip.AttributeName]bool, len(names))
	attrs := make([]kmip.Attribute, 0, len(names))
	for _, name := range names {
		if seen[name] {
			return nil, kmipserver.ErrInvalidField
		}
		seen[name] = true
		var value any
		switch name {
		case kmip.AttributeNameUniqueIdentifier:
			value = id
		case kmip.AttributeNameName:
			if e.Name == "" {
				continue
			}
			value = kmip.Name{NameValue: e.Name, NameType: kmip.NameTypeUninterpretedTextString}
		case kmip.AttributeNameObjectType:
			value = kmip.ObjectTypeSecretData
		case kmip.AttributeNameState:
			value = kmip.State(e.State)
		case kmip.AttributeNameOperationPolicyName:
			value = "default"
		case kmip.AttributeNameInitialDate:
			value = *e.InitialDate
		case kmip.AttributeNameActivationDate:
			if e.ActivationDate == nil {
				continue
			}
			value = *e.ActivationDate
		default:
			return nil, kmipserver.ErrFeatureNotSupported
		}
		attrs = append(attrs, kmip.Attribute{AttributeName: name, AttributeValue: value})
	}
	kmipserver.SetIdPlaceholder(ctx, id)
	return &payloads.GetAttributesResponsePayload{UniqueIdentifier: id, Attribute: attrs}, nil
}

func (s *server) locate(ctx context.Context, req *payloads.LocateRequestPayload) (*payloads.LocateResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	if req.MaximumItems < 0 || req.OffsetItems < 0 {
		return nil, kmipserver.ErrInvalidField
	}
	if req.ObjectGroupMember != 0 || (req.StorageStatusMask != 0 && req.StorageStatusMask != kmip.StorageStatusOnlineStorage) {
		return nil, kmipserver.ErrFeatureNotSupported
	}
	name, err := parseName(req.Attribute)
	if err != nil {
		return nil, err
	}
	ids, err := s.store.Locate(ctx, owner, name)
	if err != nil {
		return nil, internalError()
	}
	sort.Strings(ids)
	total := int32(len(ids))
	start := int(req.OffsetItems)
	if start > len(ids) {
		start = len(ids)
	}
	end := len(ids)
	if req.MaximumItems > 0 && int64(start)+int64(req.MaximumItems) < int64(end) {
		end = start + int(req.MaximumItems)
	}
	ids = ids[start:end]
	if len(ids) == 1 {
		kmipserver.SetIdPlaceholder(ctx, ids[0])
	} else {
		kmipserver.ClearIdPlaceholder(ctx)
	}
	return &payloads.LocateResponsePayload{LocatedItems: &total, UniqueIdentifier: ids}, nil
}

// Query reports only requested capabilities of this server. The same client
// authorization applies as for any other batch item.
func (s *server) query(ctx context.Context, req *payloads.QueryRequestPayload) (*payloads.QueryResponsePayload, error) {
	owner, err := ownerFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || len(req.QueryFunction) == 0 {
		return nil, kmipserver.ErrInvalidMessage
	}
	out := &payloads.QueryResponsePayload{}
	for _, fn := range req.QueryFunction {
		switch fn {
		case kmip.QueryFunctionOperations:
			out.Operations = []kmip.Operation{
				kmip.OperationQuery, kmip.OperationDiscoverVersions, kmip.OperationRegister,
				kmip.OperationGet, kmip.OperationLocate, kmip.OperationActivate,
				kmip.OperationModifyAttribute, kmip.OperationGetAttributes,
			}
		case kmip.QueryFunctionObjects:
			out.ObjectType = []kmip.ObjectType{kmip.ObjectTypeSecretData}
		case kmip.QueryFunctionServerInformation:
			out.VendorIdentification = "KMIP Server for Cloudron"
		case kmip.QueryFunctionApplicationNamespaces, kmip.QueryFunctionExtensionList, kmip.QueryFunctionExtensionMap, kmip.QueryFunctionAttestationTypes:
			// There are no supported entries for these functions.
		default:
			return nil, kmipserver.ErrFeatureNotSupported
		}
	}
	if observer, ok := s.store.(interface{ ObserveQuery(string, string) }); ok {
		fp, err := fingerprintFromContext(ctx)
		if err != nil {
			return nil, err
		}
		observer.ObserveQuery(owner, fp)
	}
	return out, nil
}

func discover(_ context.Context, req *payloads.DiscoverVersionsRequestPayload) (*payloads.DiscoverVersionsResponsePayload, error) {
	if req == nil {
		return nil, kmipserver.ErrInvalidMessage
	}
	supported := []kmip.ProtocolVersion{kmip.V1_4, kmip.V1_3, kmip.V1_2, kmip.V1_1, kmip.V1_0}
	var out []kmip.ProtocolVersion
	for _, version := range supported {
		if len(req.ProtocolVersion) == 0 {
			out = append(out, version)
			continue
		}
		for _, requested := range req.ProtocolVersion {
			if version == requested {
				out = append(out, version)
				break
			}
		}
	}
	return &payloads.DiscoverVersionsResponsePayload{ProtocolVersion: out}, nil
}
