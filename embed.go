// Package mayak embeds the web UI (public/) into the Go binary.
// It lives at the module root because go:embed cannot reach parent folders.
package mayak

import "embed"

//go:embed public
var Public embed.FS

// Changelog: CHANGELOG.md, for the page "What's new" (queue 111).
//
//go:embed CHANGELOG.md
var Changelog string
