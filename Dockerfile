# The OpenBao and Go images are pinned to immutable multi-platform indexes.
FROM ghcr.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 AS openbao
FROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/kmip-cloudron ./cmd/kmip-cloudron \
    && mkdir -p /out/licenses/kmip-go \
    && cp /go/pkg/mod/github.com/ovh/kmip-go@v0.10.0/LICENSE /out/licenses/kmip-go/LICENSE \
    && cp -R /go/pkg/mod/github.com/ovh/kmip-go@v0.10.0/LICENSES /out/licenses/kmip-go/LICENSES

FROM cloudron/base:6.0.2@sha256:3b2c72e405f6e04abd52d22fc285e08710df9e6bdaef3c1850b0c27f00d5bc7b
WORKDIR /app/code
COPY --from=build /out/kmip-cloudron /app/code/kmip-cloudron
COPY --from=build /out/licenses/kmip-go /app/code/licenses/kmip-go
COPY --from=build /usr/share/common-licenses/Apache-2.0 /app/code/licenses/kmip-go/Apache-2.0.txt
COPY --from=build /usr/local/go/LICENSE /app/code/licenses/go/LICENSE
COPY --from=openbao /usr/bin/bao /usr/local/bin/bao
COPY --from=openbao /licenses/mozilla.txt /app/code/licenses/openbao/MPL-2.0.txt
COPY LICENSE NOTICE.md /app/code/licenses/
COPY CloudronManifest.json icon.svg icon.png start.sh /app/code/
RUN chmod 0755 /app/code/start.sh /app/code/kmip-cloudron /usr/local/bin/bao \
    && mkdir -p /app/data /app/code/seal /run/kmip-server

EXPOSE 8080 5696
CMD ["/app/code/start.sh"]
