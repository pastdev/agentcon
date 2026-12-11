//go:build windows

package term

import "golang.org/x/sys/windows"

// EnableVT turns on virtual terminal processing for the console output on
// fd, so ANSI colors and cursor controls are interpreted rather than
// printed. It reports whether they will be.
func EnableVT(fd int) bool {
	h := windows.Handle(fd)
	var mode uint32
	err := windows.GetConsoleMode(h, &mode)
	if err != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
