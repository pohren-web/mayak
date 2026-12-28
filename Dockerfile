# Mayak in a container. Pure Go (no cgo), so the runtime image is tiny.
#   docker build -t mayak .
#   docker run -p 3000:3000 -v mayak-data:/data mayak
# The program is cross-compiled on the machine that builds, so an image for
# another processor (docker buildx, release.yml) takes no longer.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY embed.go ./
COPY cmd ./cmd
COPY internal ./internal
COPY public ./public
COPY CHANGELOG.md ./
# the licences of what is linked in, Go's own among them, go with the program
RUN { echo "Third-party software linked into Mayak"; \
      for d in "$(go env GOROOT)" $(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Dir}}{{end}}{{end}}' ./cmd/mayak | sort -u); do \
        for f in "$d"/LICENSE* "$d"/LICENCE* "$d"/COPYING*; do \
          if [ -f "$f" ]; then printf '\n==== %s\n\n' "${d#/go/pkg/mod/}"; cat "$f"; fi; \
        done; \
      done; } > /out-notices.txt
ARG VERSION=0.8.0
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X mayak/internal/config.Version=${VERSION}" -o /out/mayak ./cmd/mayak

# an exact version: the same source gives the same image
FROM alpine:3.25.1
RUN adduser -D -H -u 10001 mayak && mkdir -p /data && chown mayak:mayak /data
COPY --from=build /out/mayak /usr/local/bin/mayak
COPY LICENSE /usr/share/licenses/mayak/LICENSE
COPY --from=build /out-notices.txt /usr/share/licenses/mayak/THIRD-PARTY-NOTICES.txt
USER mayak
ENV DATA_DIR=/data HOST=0.0.0.0 PORT=3000
VOLUME ["/data"]
# 3443: HTTPS when HTTPS_PORT=3443 is set (certificate in /data/tls); 5514: syslog
EXPOSE 3000 3443 5514/udp 5514/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD wget -qO- http://127.0.0.1:3000/api/health >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/mayak"]
CMD ["serve"]
