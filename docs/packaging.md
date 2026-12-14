# KMIP Server for Cloudron · Community beta

Tested on Synology DS425+ with DSM 7.4.1 for KMIP connectivity and certificate renewal.

## Runtime and network contract

The minimum Cloudron version is 10.1.0. A Cloudron staff member identified a
[problem in 10.0.5 with `proxyAuth` regex exclusions](https://forum.cloudron.io/topic/16023/better-cloudron-release-rollout/6)
that was fixed in 10.1.
The package also uses `packageUrl` (10.0.0), SCIM (introduced in 9.2),
`persistentDirs`, `backupCommand` and `restoreCommand` (9.1.0 or later).
Validate the proxy configuration and authentication on the exact Cloudron
release used for qualification.

The Go app runs as the unprivileged `cloudron` account. `start.sh` passes these
paths and ports to the process:

| Variable | Meaning |
| --- | --- |
| `KMIP_DATA_DIR=/app/data` | Application state and backup artifacts, included in application backups. |
| `KMIP_SEAL_DIR=/app/code/seal` | Persistent secret and OpenBao Raft working directory, excluded from filesystem application backups. |
| `HTTP_PORT=8080` | Internal HTTP listener behind Cloudron proxy authentication. |
| `KMIP_PORT` | External port selected by the operator. Cloudron leaves this unset when the port is disabled. The app listens internally on 5696 only when enabled. |

`/run/kmip-server` is temporary and is recreated at startup. The root filesystem
is otherwise treated as read-only. Files and directories are private to the
`cloudron` account. The startup script does not initialise or replace secrets.

The TCP port is initially disabled in the Cloudron install form. When enabled,
Cloudron can publish it beyond the private network; the manifest does not provide
a source-IP filter. Configure and verify the external network restriction before
using it. The web SSO wall does not protect the KMIP listener. Its mutual TLS
authentication and per-device authorisation are separate requirements.

`/health` is the only web route excluded from Cloudron `proxyAuth`. It reports
HTTP process liveness, not permission to serve KMIP keys. The authenticated
dashboard must report separately whether the vault is sealed or unavailable.
Cloudron SSO protects the other web routes; the application must still enforce
its own admin/observer authorisation and trust identity headers only from the
configured Cloudron reverse proxy. The SCIM addon provides the read-only
`CLOUDRON_SCIM_ORIGIN` and `CLOUDRON_SCIM_TOKEN` environment variables. Its
`admin` role includes both platform administrators and app operators.

## Email alerts

The [Cloudron sendmail addon](https://docs.cloudron.io/packaging/addons/#sendmail)
supplies the relay and sender. The app uses authenticated SMTPS with a verified
server certificate. It connects to Cloudron's internal `mail` service on the
provided SMTPS port and verifies the certificate against the supplied mail FQDN.
Dashboard warnings work without mail. Only KMIP administrators
can save a recipient, request a test or acknowledge a missing key. Mail is off by
default and a clone on a different hostname requires a new opt-in.

While running, the app checks every five minutes for a locked, unavailable or
unrestored vault and expiring server, CA and active NAS certificates. Reminders
use 30 days, 7 days, 24 hours and expiry. The app sends one summary when the set
of current warnings changes, retries failed active warnings and stores the last
accepted summary digest across restarts. A missing record on a read triggers a
check immediately and remains flagged until acknowledged. Messages may include
NAS display names and dates. They omit key values, identifiers and credentials.

An accepted message confirms relay acceptance only. Use separate monitoring for
an outage of the app, the mail relay or the Cloudron host.

## Backup, restore and recovery

> **Keep a vault backup on storage independent of the NAS it protects.**
> If the NAS is locked, you need to access the backup before the vault can
> unlock it. A second share on the same NAS has the same dependency.

For an embedded vault, choose a Cloudron backup destination you can reach
while the NAS is offline. Keep the recovery file separate from the backup
and test restoring both on an isolated instance.

### DSM connection check

DSM 7.4.1 reads the subject alternative name on the client certificate
before sending its first KMIP request. Renew older client certificates
without this extension. New certificates include an identifier under
`.invalid` that does not need a DNS entry. The server address still needs
to match its own certificate and be reachable from the NAS.

After assigning the client certificate to KMIP, verify the server identity
in DSM and select Test Connection. Check NAS connection in the enrollment
guide reads activity for the newly issued identity since server startup.
A successful Query confirms communication only. Never infer that a volume
can be unlocked from this result.

### Vault recovery requirements

For an external vault, use a trusted HTTPS endpoint, a dedicated KV v2 mount,
and a scoped token which also permits reading auth/token/lookup-self. The
external data and the app token need their own recovery procedure.

For embedded OpenBao, save the setup kit outside the app before acknowledging
receipt. The pending copy is accessible only through the administrator API
until acknowledgement. It contains privileged material, including the initial
root token. Keep it separate from the application backup. An interruption
during OpenBao initialization itself can still require manual intervention.
On a fresh system, a successfully staged snapshot can leave the vault in
recovery-required state. Open Settings as an authorized administrator and
provide the original kit before attempting to enroll devices again. Use the
original app domain. Restored device identities are suspended. Reconcile
operator grants and revocations separately before issuing new certificates.
The DNS name, app directory and OpenBao state must match the intended restore.

Cloudron runs `/app/code/start.sh cloudron-backup` in a temporary container
sharing the live application's network namespace. The Go command must produce
an atomically published, consistent OpenBao Raft snapshot under `/app/data`
and coordinate the corresponding device identities and revocations. It must
fail the backup when a consistent snapshot cannot be made. A live filesystem
copy of Raft files is not a valid substitute.

Cloudron runs `/app/code/start.sh cloudron-restore` in a temporary container
before starting the application. The Go command must validate and restore the
snapshot without silently replacing existing state or generating a new unseal
key. Restore after an unseal-key loss requires the independently stored original
key; OpenBao recovery keys are not a replacement for that key. In external
OpenBao mode, the external service and its backup are the operator's
responsibility. A restore must not cause previously revoked devices to regain
access. Verify these requirements in an isolated restore rehearsal before use.

`persistentDirs` excludes `/app/code/seal` from the application filesystem
backup. A full host or VM backup can still include that directory. Store an
independent recovery copy of the automatic unseal key in the user's authorised
password manager, and test the absence of the key from application exports.
Compromise of a running host can expose both the active key and vault state.
OpenBao 2.x does not use `mlock`. Its [installation guidance](https://openbao.org/docs/install/)
recommends encrypted swap or disabling swap for the process so secret material
is not left in unprotected swap. This package does not change host or Docker
swap settings. Review those settings before use with real keys.

## Build provenance

The Dockerfile pins the official OpenBao 2.7.3 image by OCI index digest and
copies its `bao` binary and MPL 2.0 licence into the runtime image. The Go
builder is pinned to 1.26.12 and its OCI index digest. The runtime base is
Cloudron `base:6.0.1`, pinned by digest. `go mod verify` checks the downloaded
Go dependencies; the `kmip-go` licence and notices are included in the image.
Keep the image and language versions updated after checking release notes and
testing upgrade and rollback. Never use floating `latest` tags for a release.

Cloudron documents x86-64 hosts. Build for `linux/amd64` and validate with the
installed Cloudron version. The [version catalog](https://raw.githubusercontent.com/jbjardine/kmip-cloudron/main/CloudronVersions.json) references images by digest.

## Release checks

Use disposable storage to check installation, updates, rollback, restore and recovery before relying on a new configuration. Keep a separate copy of the DSM recovery material. Test the connection again after changing a certificate.
