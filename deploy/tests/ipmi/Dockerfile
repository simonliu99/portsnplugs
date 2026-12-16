FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /peer
COPY deploy/tests/ipmi/go.mod deploy/tests/ipmi/go.sum ./
RUN go mod download
COPY deploy/tests/ipmi/main.go ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /ipmi-peer .

FROM scratch
COPY --from=build /ipmi-peer /ipmi-peer
ENTRYPOINT ["/ipmi-peer"]
