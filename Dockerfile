# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS build
WORKDIR /src
RUN apk add --no-cache build-base
COPY go.mod ./
RUN go mod download
COPY . .
RUN go mod tidy && CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mikrotik-central ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata su-exec && addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app
WORKDIR /app
COPY --from=build /out/mikrotik-central /app/mikrotik-central
RUN mkdir -p /app/data && chown -R app:app /app
ENV APP_ADDR=:3099 DATA_DIR=/app/data
EXPOSE 3099
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD wget -q -O - http://127.0.0.1:3099/api/health >/dev/null || exit 1
ENTRYPOINT ["sh", "-c", "mkdir -p \"$DATA_DIR\" && chown -R app:app \"$DATA_DIR\" && exec su-exec app /app/mikrotik-central"]
