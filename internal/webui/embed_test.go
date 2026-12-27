package webui

import (
	"io/fs"
	"testing"
)

func TestIndexIsEmbedded(t *testing.T) {
	if b, err := fs.ReadFile(FS(), "index.html"); err != nil || len(b) == 0 {
		t.Fatalf("index.html: %d bytes, %v", len(b), err)
	}
}
