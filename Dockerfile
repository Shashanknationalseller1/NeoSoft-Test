
FROM golang:1.25-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build \
    -o /app/api ./cmd/api

FROM alpine:3.21

RUN apk add --no-cache ca-certificates && addgroup -S app && adduser -S app -G app

WORKDIR /app

COPY --from=builder /app/api .
COPY --from=builder /app/docs ./docs

USER app

EXPOSE 8080

CMD ["./api"]
