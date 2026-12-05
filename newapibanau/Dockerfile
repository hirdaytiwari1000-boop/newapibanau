# Stage 1: build
FROM golang:1.24-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -trimpath -o checker .

# Stage 2: minimal runtime
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app
COPY --from=builder /app/checker .
COPY sites.txt .

ENV PORT=8080 \
    HOST=0.0.0.0 \
    GOGC=400 \
    GOMEMLIMIT=1700MiB

EXPOSE 8080

CMD ["./checker"]
