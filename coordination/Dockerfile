FROM golang:1.26.4-alpine AS build
WORKDIR /src/coordination
COPY coordination/go.mod coordination/go.sum ./
COPY shared/relayticket /src/shared/relayticket
RUN go mod download
COPY coordination/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/coordination .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 ghostwire && mkdir -p /data && chown ghostwire:ghostwire /data
WORKDIR /app
COPY --from=build /out/coordination /usr/local/bin/coordination
USER 10001
ENV GHOSTWIRE_LISTEN_ADDR=0.0.0.0:8000 GHOSTWIRE_DATABASE_PATH=/data/ghostwire.db
VOLUME ["/data"]
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/coordination"]
