# Diktat

A pair of CLI tools for a fully unidirectional file transfer over UDP. 

Because the receiver does not (and cannot) communicate with the sender, file integrity is not guaranteed. In practice, this works fine on a point-to-point copper link with a direct Ethernet connection, but it can and *will* mangle files that go over wireless connections.

## Receiver 

1. Build with `go build -o diktat_receive ./cmd/diktat_receive`
2. Start with `DIKTAT_PORT=51234 ./diktat_receive` (defaults to 51234 if env var is unset)

## Sender

1. Build with `go build -o diktat ./cmd/diktat`
2. Send a file with `DIKTAT_PEER=192.168.0.241:51234 ./diktat file.txt`
