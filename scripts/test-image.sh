#!/bin/sh
# No ports published, no real Cloudron, and no data from the host.
set -eu
image=${1:-kmip-cloudron:0.4.2}
work=$(mktemp -d)
container=""
clone=""
cleanup() {
  if [ -n "$clone" ]; then docker rm -fv "$clone" >/dev/null; fi
  if [ -n "$container" ]; then docker rm -fv "$container" >/dev/null; fi
  rm -f "$work/probe"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$work/probe" ./integration/containersmoke
for port in "" 5696; do
  container=$(docker run --platform linux/amd64 --network none --read-only -d \
    --tmpfs /run --tmpfs /tmp --volume /app/data --volume /app/code/seal \
    --mount "type=bind,source=$work/probe,target=/probe,readonly" \
    -e CLOUDRON_APP_DOMAIN=kmip.example.test -e CLOUDRON_PROXY_IP=127.0.0.1 \
    -e CLOUDRON_SCIM_ORIGIN=http://127.0.0.1:3007 -e CLOUDRON_SCIM_TOKEN=synthetic \
    -e KMIP_PORT="$port" "$image")
  docker exec "$container" /probe setup
  docker run --rm --platform linux/amd64 --read-only --tmpfs /run --tmpfs /tmp \
    --network "container:$container" --volumes-from "$container" \
    "$image" /app/code/start.sh cloudron-backup
  if [ -z "$port" ]; then
    clone=$(docker create --platform linux/amd64 --network none --read-only \
      --tmpfs /run --tmpfs /tmp --volume /app/data --volume /app/code/seal \
      --mount "type=bind,source=$work/probe,target=/probe,readonly" \
      -e CLOUDRON_APP_DOMAIN=restored.example.test -e CLOUDRON_PROXY_IP=127.0.0.1 \
      -e CLOUDRON_SCIM_ORIGIN=http://127.0.0.1:3007 -e CLOUDRON_SCIM_TOKEN=synthetic "$image")
    docker cp "$container:/app/data/." - | docker cp - "$clone:/app/data/"
    docker run --rm --platform linux/amd64 --network none --read-only \
      --tmpfs /run --tmpfs /tmp --volumes-from "$clone" "$image" \
      /app/code/start.sh cloudron-restore
    docker start "$clone" >/dev/null
    docker exec "$container" cat /run/synthetic-kit | docker exec -i "$clone" /probe restore
    docker rm -fv "$clone" >/dev/null
    clone=""
  fi
  docker restart "$container" >/dev/null
  docker exec "$container" /probe check
  docker rm -fv "$container" >/dev/null
  container=""
done
