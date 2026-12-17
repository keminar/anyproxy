//go:build !linux

package proto

func isLocalInterfaceSource(string) bool { return false }
