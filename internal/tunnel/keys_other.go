//go:build !windows

package tunnel

func restrictFile(string) error { return nil }
