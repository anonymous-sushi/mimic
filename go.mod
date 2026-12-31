module github.com/saucesteals/mimic/v2

go 1.27.5

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/anonymous-sushi/quicx v0.0.0
	github.com/klauspost/compress v1.21.0
	github.com/quic-go/qpack v0.6.0
	github.com/saucesteals/tlsx v0.1.1
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
)

require (
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/anonymous-sushi/quicx => /root/quicx

replace github.com/saucesteals/tlsx => /root/tlsx
