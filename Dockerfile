FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /llm-check ./cmd/llm-check

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 checker
COPY --from=build /llm-check /usr/local/bin/llm-check
USER checker
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["llm-check"]
CMD ["-listen", "0.0.0.0:8080"]
