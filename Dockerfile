# sipgrep in a container: the static binary on an empty image.
#
#   docker build -t sipgrep .
#   docker run --rm -it --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN sipgrep -d any
#   docker run --rm -v "$PWD:/data" sipgrep cli -C -I /data/capture.pcap INVITE
#   docker run --rm -p 9060:9060/udp sipgrep cli -L udp:0.0.0.0:9060
#
# Live capture of the host's traffic needs --net=host and the NET_RAW
# capability.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG COMMIT=docker
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/sipcapture/sipgrep/internal/version.Commit=${COMMIT}" \
    -o /sipgrep ./cmd/sipgrep

FROM scratch
COPY --from=build /sipgrep /usr/bin/sipgrep
COPY config/sipgreprc /etc/sipgreprc
ENV TERM=xterm-256color HOME=/data
WORKDIR /data
ENTRYPOINT ["/usr/bin/sipgrep"]
