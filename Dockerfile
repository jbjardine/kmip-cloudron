# The OpenBao and Go images are pinned to immutable multi-platform indexes.
FROM ghcr.io/openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908 AS openbao
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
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
