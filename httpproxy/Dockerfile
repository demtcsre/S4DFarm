FROM golang:1.18-alpine AS build

WORKDIR /app
COPY go.* ./
RUN go mod download

COPY proxy proxy
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o cacheproxy proxy/main.go

FROM alpine:3.19

COPY --from=build /app/cacheproxy /cacheproxy

CMD ["/cacheproxy"]
