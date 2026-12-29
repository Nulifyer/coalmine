FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w' -o /coalmine .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /coalmine /usr/local/bin/coalmine
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/coalmine"]
