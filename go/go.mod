module github.com/c2FmZQ/sshterm

go 1.27.5

godebug multipathtcp=0

require (
	github.com/c2FmZQ/webauthn v0.1.1-0.20261210185147-85f861cc1c2b
	github.com/c2FmZQ/websocket v0.1.0
	github.com/chromedp/cdproto v0.161.3
	github.com/chromedp/chromedp v0.24.6
	github.com/pires/go-proxyproto v0.16.0
	github.com/pkg/sftp v1.13.13
	github.com/urfave/cli/v2 v2.27.7
	golang.org/x/crypto v0.60.0
	golang.org/x/image v0.48.0
	golang.org/x/term v0.49.0
)

require (
	github.com/cpuguy83/go-md2man/v2 v2.0.7 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/go-json-experiment/json v1.27.2 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	github.com/xrash/smetrics v0.0.0-20261013231157-39c47d93efba // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace golang.org/x/crypto => github.com/rthellend/crypto v0.0.0-20261210195032-65c5db9c3f80
