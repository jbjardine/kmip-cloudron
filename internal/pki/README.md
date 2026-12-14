# Experimental NAS identity registry

This package is a local private CA and identity registry for the KMIP prototype.
It does not establish Synology compatibility and is not qualified for production.
Private client keys must stay with their owners. Only signed CSRs are accepted.

`Open` requires a dedicated private directory and holds an exclusive advisory
lock until `Close`. The registry persists its CA key, TLS server key,
certificates, identities and administrative events in one atomic state file.
The directory and files are protected with 0700 and 0600 permissions. This is
not encryption at rest. Protect the host and encrypt any backups. Loss of the
state file after initialization fails closed rather than generating a new CA.

`TLSConfig` verifies client certificates at handshake. It does not replace
authorization on every KMIP request. The caller must pass `Resolve` to the
protocol layer and enforce authorization for every batch item. A request that
passed `Resolve` immediately before revocation may still be in flight. Stronger
immediate revocation requires coordinating in-flight requests and connections.

`Issue` creates a device identity or starts certificate rotation. During
rotation, the old and pending certificates map to the same stable identity.
`Confirm` retires the old certificate after the administrator has independently
confirmed that DSM can unlock with the new one. `Revoke` immediately denies all
credentials on subsequent resolution without deleting keys. An administrator
who verifies the device out of band may call `Reenroll` with a fresh client key
to restore the same identity, then `Confirm` after DSM validation.

Restoring an old snapshot can resurrect an authorization that was revoked
after the snapshot. The application restore process must call `OpenForRestore`
before the KMIP listener starts and serve using the returned registry. It
requires existing, valid state, preserves the CA and NAS identities, replaces
the server certificate if the hostname changed, quarantines every active device
and retires pending credentials in one state transaction. An interrupted or
failed restore leaves a marker that makes ordinary `Open` fail; retry the restore
after fixing the cause. An administrator must reconcile each identity against
independent records, issue a fresh CSR for its stable ID, and confirm the new
certificate. This package cannot prove that the administrator's records are
current. An arbitrary process starting a restored database without invoking
the restore hook would still be unsafe.

An uncertain state write returns `ErrCommitUncertain` and disables the open
registry. Stop service, close, reopen and inspect the state before any retry.
The package records administrative events without private keys or CSR content.
`LastSeen` remains empty until a verified signal is integrated.
