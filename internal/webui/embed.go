// Package webui embeds the built dashboard.
//
// go:embed cannot reach ../../dashboard/dist, so build-ui.sh copies it here.
// The committed dist/index.html is a placeholder that keeps `go build` working
// without Node.
package webui

import (
	"embed"
	"io/fs"
)

//go:generate sh build-ui.sh

//go:embed all:dist
var files embed.FS

// FS returns the dashboard with index.html at its root.
func FS() fs.FS {
	sub, err := fs.Sub(files, "dist")
	if err != nil {
		panic(err) // only for an invalid path, and "dist" is a constant
	}
	return sub
}
