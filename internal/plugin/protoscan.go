package plugin

import (
	"bytes"
	"path"
	"strings"
	"time"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/engine"
)

// ProtoScanID is the provider's name in configuration and results; ProtoScanPlugin is the name the plugin
// announces.
const (
	ProtoScanID     = "proto-scan"
	ProtoScanPlugin = "proto-scan"
)

// CheckBinaryKeys is the check proto-scan performs: private keys built into binary files.
var CheckBinaryKeys = engine.CheckSpec{
	ID:    "secret.binary-keys",
	Title: "바이너리 파일에 박혀 있는 개인 키",
	Kind:  core.KindSecret,
}

// binaryExtensions are file name endings that are sent to proto-scan even when the first bytes hold no NUL
// byte: containers of keys and certificates, and executables and libraries, which can start with a long text
// header.
var binaryExtensions = map[string]bool{
	".der": true, ".cer": true, ".crt": true, ".p12": true, ".pfx": true, ".p8": true, ".pk8": true, ".key": true,
	".jks": true, ".keystore": true, ".bks": true, ".bin": true, ".dat": true, ".so": true, ".dll": true,
	".dylib": true, ".exe": true, ".wasm": true, ".o": true, ".a": true, ".class": true,
}

// isBinary reports whether proto-scan examines a file: it has a NUL byte among its first bytes — the test Git
// uses to call a file binary — or its name ends in one of binaryExtensions (letter case ignored).
func isBinary(rel string, head []byte) bool {
	return bytes.IndexByte(head, 0) >= 0 || binaryExtensions[strings.ToLower(path.Ext(rel))]
}

// NewProtoScan returns the proto-scan provider: the plugin plugins/proto-scan looks for private keys inside
// binary files.
func NewProtoScan() engine.Provider {
	return NewProvider(Definition{
		Info: engine.ProviderInfo{
			ID:      ProtoScanID,
			Title:   "proto-scan — 바이너리 파일 속 개인 키 (Rust 플러그인)",
			Stage:   core.StageSource,
			Checks:  []engine.CheckSpec{CheckBinaryKeys},
			Timeout: 20 * time.Minute,
		},
		Plugin:  ProtoScanPlugin,
		Select:  isBinary,
		Nothing: "검사할 바이너리 파일이 없어요",
	})
}
