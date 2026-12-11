//go:build !windows

package term

// EnableVT reports whether the terminal on fd interprets ANSI colors and
// cursor controls. Terminals outside Windows always do.
func EnableVT(int) bool { return true }
