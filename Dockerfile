FROM golang:1.25.4 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegis .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/aegis /aegis
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/aegis"]
