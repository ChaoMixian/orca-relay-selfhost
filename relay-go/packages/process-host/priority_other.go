//go:build !linux

package processhost

func dropInheritedNiceBoost(pid int) {}
