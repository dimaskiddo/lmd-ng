package desktop

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	getConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	freeConsole           = kernel32.NewProc("FreeConsole")
)

// ReleaseConsole closes the console window when this process is the only one
// using it, which is the case when Windows started the agent at login. A
// terminal the user opened is shared with the shell and stays.
func ReleaseConsole() {
	var pids [2]uint32

	if n, _, _ := getConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 2); n == 1 {
		freeConsole.Call()
	}
}
