# Local KMIP integration tests

Run the integration tests with `go test -race -v ./integration`.
They generate short-lived TLS certificates in memory and bind exclusively to
`127.0.0.1`. The default test connects the KMIP prototype and the OpenBao
adapter to a small in-process KV v2 fixture. This is a protocol test with a
fake KV service, not a validation against OpenBao or Synology DSM.

To additionally exercise a real **disposable local OpenBao dev server**,
provide all three environment variables before running the same command:

- `KMIP_BAO_DEV_URL`: the loopback IP and HTTP port of the dev server.
- `KMIP_BAO_DEV_TOKEN`: its short-lived synthetic root or test token.
- `KMIP_BAO_DEV_MOUNT`: the dedicated KV v2 test mount, such as `secret`.

The real-server test rejects non-loopback hosts. The test data is synthetic,
but it is written to the selected mount. Start a fresh dev instance and destroy
it after the test. Never provide a production server or credential. When the
variables are absent, this test is skipped and the fixture test still runs.

The suite checks version negotiation and a synthetic DSM-like lifecycle with
Register, Activate, ModifyAttribute, GetAttributes, Locate and Get. It covers
unnamed records, strict update CAS, concurrent reads, rejection of missing or
untrusted certificates, unsupported security attributes and simulated KV
outages. It exercises two registered identities with the same certificate
common name, certificate rotation, live revocation, per-client isolation and
registry reload. A Node WebCrypto test validates the generated CSR and its
private key in memory without printing or persisting that key.

These are synthetic checks. They do not prove compatibility with real Synology
DSM, recovery across an OpenBao restart, backup restoration or production
readiness. Certificate keys and test records remain disposable test data.
