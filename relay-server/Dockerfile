FROM golang:1.26-alpine AS build
WORKDIR /src/relay-server
COPY shared/relayticket /src/shared/relayticket
COPY relay-server/go.mod ./go.mod
COPY relay-server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ghostwire-relay .

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && addgroup -S ghostwire && adduser -S -G ghostwire -h /nonexistent ghostwire
COPY --from=build /out/ghostwire-relay /usr/local/bin/ghostwire-relay
USER ghostwire
EXPOSE 8443/tcp
ENTRYPOINT ["/usr/local/bin/ghostwire-relay"]
