#!/bin/sh
set -eu
umask 077

# Cloudron may change ownership during restore or restart. The two paths are
# separate mounts: seal contains the automatic unseal secret and is intentionally
# excluded from the filesystem backup. Never generate a secret in this script.
for path in /app/data /app/code/seal; do
    if [ ! -d "$path" ] || [ -L "$path" ]; then
        echo "Required Cloudron persistent directory is unavailable: $path" >&2
        exit 1
    fi
done

case "${1:-serve}" in
    cloudron-backup)
        # A temporary backup container shares the live app's network namespace.
        # Do not change file ownership while the service is running.
        ;;
    serve|cloudron-restore)
        # Do not follow symbolic links or change files outside either mount.
        for path in /app/data /app/code/seal; do
            find "$path" -xdev -type d -exec chown cloudron:cloudron {} + -exec chmod 0700 {} +
            find "$path" -xdev -type f -links 1 -exec chown cloudron:cloudron {} + -exec chmod 0600 {} +
        done
        ;;
    *)
        echo "Unknown startup operation" >&2
        exit 1
        ;;
esac

mkdir -p /run/kmip-server
chown cloudron:cloudron /run/kmip-server
chmod 0700 /run/kmip-server
export HOME=/run/kmip-server
export KMIP_DATA_DIR=/app/data
export KMIP_SEAL_DIR=/app/code/seal
export HTTP_PORT=8080

# The service listens on container port 5696 only when Cloudron supplies
# KMIP_PORT. The environment value is the selected external port, not the
# container listener port. Web SSO does not protect the TCP listener.
if [ "$#" -eq 0 ]; then
    exec /usr/local/bin/gosu cloudron:cloudron /app/code/kmip-cloudron
fi
exec /usr/local/bin/gosu cloudron:cloudron /app/code/kmip-cloudron "$@"
