//go:build windows

package agent

import (
	"golang.org/x/sys/windows"
)

// hardLinkCount returns the number of hard links to the file at path.
// ok=false means the platform query failed; callers then skip the check
// rather than guessing.
func hardLinkCount(path string) (uint64, bool) {
	h, err := windows.Open(path, windows.O_RDONLY, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0, false
	}
	return uint64(info.NumberOfLinks), true
}
