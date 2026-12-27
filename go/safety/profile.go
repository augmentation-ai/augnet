// Package safety enforces QuantNet's Day-1 zero-tolerance CSAM & illegal-abuse
// protocol guardrails across public *.vpqn services, relays, directories, and clients.
package safety

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"strings"
	"unicode/utf8"
)

// ServiceProfile declares the strict structured scope allowed for public/federated *.vpqn services.
type ServiceProfile string

const (
	ProfileMCP      ServiceProfile = "mcp-jsonrpc"    // structured MCP JSON-RPC 2.0 tool/resource calls
	ProfileTypedAPI ServiceProfile = "typed-json-api" // structured JSON API payloads
	ProfileTextCode ServiceProfile = "text-code"      // UTF-8 plain text, markdown, or source code
)

// ValidatePublicProfile verifies that p is an allowed structured agent-RPC profile
// (disallowing anonymous bulk media / image / video hosting on hosted relays).
func ValidatePublicProfile(p ServiceProfile) error {
	switch p {
	case ProfileMCP, ProfileTypedAPI, ProfileTextCode:
		return nil
	default:
		return fmt.Errorf("safety: public service profile %q is disallowed; must be mcp-jsonrpc, typed-json-api, or text-code", p)
	}
}

// IsDisallowedMediaMIME returns true for media/binary MIME types prohibited on public relays.
func IsDisallowedMediaMIME(contentType string) bool {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		// Fail closed on malformed content-type headers at public boundaries.
		return true
	}
	mt := strings.ToLower(mediaType)
	if strings.HasPrefix(mt, "image/") ||
		strings.HasPrefix(mt, "video/") ||
		strings.HasPrefix(mt, "audio/") ||
		mt == "application/octet-stream" ||
		mt == "application/pdf" ||
		mt == "application/zip" ||
		mt == "application/x-tar" ||
		mt == "multipart/form-data" {
		return true
	}
	return false
}

// HasBinaryOrMediaMagic checks payload prefixes for raw image/video/audio/archive magic bytes
// so disguised binary/media streams fail closed even with a spoofed text/JSON Content-Type.
func HasBinaryOrMediaMagic(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	prefixes := [][]byte{
		{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, // PNG
		{0xff, 0xd8, 0xff},                           // JPEG
		{'G', 'I', 'F', '8', '7', 'a'},               // GIF87a
		{'G', 'I', 'F', '8', '9', 'a'},               // GIF89a
		{'R', 'I', 'F', 'F'},                         // WEBP / AVI / WAV
		{0x1a, 0x45, 0xdf, 0xa3},                     // Matroska / WebM
		{'%', 'P', 'D', 'F', '-'},                    // PDF
		{'P', 'K', 0x03, 0x04},                       // ZIP
		{0x49, 0x44, 0x33},                           // MP3 ID3
		{'O', 'g', 'g', 'S'},                         // Ogg
		{'f', 'L', 'a', 'C'},                         // FLAC
		{'B', 'M'},                                   // BMP (when followed by non-UTF8 / binary)
	}
	for _, p := range prefixes {
		if len(payload) >= len(p) && bytes.HasPrefix(payload, p) {
			if bytes.Equal(p, []byte{'B', 'M'}) && utf8.Valid(payload) && !bytes.ContainsRune(payload, 0) {
				continue
			}
			return true
		}
	}
	// MP4 / ISO BMFF: bytes 4..8 == "ftyp"
	if len(payload) >= 8 && bytes.Equal(payload[4:8], []byte("ftyp")) {
		return true
	}
	// Null bytes or invalid UTF-8 indicate raw binary streams.
	if bytes.IndexByte(payload, 0) >= 0 || !utf8.Valid(payload) {
		return true
	}
	return false
}

// ValidatePublicPayload enforces strict typed-agent-RPC scope on public service traffic.
func ValidatePublicPayload(profile ServiceProfile, contentType string, payload []byte) error {
	if err := ValidatePublicProfile(profile); err != nil {
		return err
	}
	if IsDisallowedMediaMIME(contentType) {
		return fmt.Errorf("safety: disallowed media/binary content-type %q on public .vpqn service", contentType)
	}
	if HasBinaryOrMediaMagic(payload) {
		return errors.New("safety: raw binary or media magic bytes rejected on public .vpqn service")
	}
	switch profile {
	case ProfileMCP:
		var obj map[string]any
		if err := json.Unmarshal(payload, &obj); err != nil {
			return fmt.Errorf("safety: mcp-jsonrpc payload must be valid JSON object: %w", err)
		}
		if v, _ := obj["jsonrpc"].(string); v != "2.0" {
			return errors.New("safety: mcp-jsonrpc payload missing jsonrpc=\"2.0\"")
		}
	case ProfileTypedAPI:
		if !json.Valid(payload) {
			return errors.New("safety: typed-json-api payload must be valid JSON")
		}
	case ProfileTextCode:
		// Already verified valid UTF-8 with no null bytes or media magic.
	}
	return nil
}
