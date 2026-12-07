//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// hardLinkCount returns the number of hard links to the file at path.
// ok=false means the platform query failed; callers then skip the check
// rather than guessing.
func hardLinkCount(path string) (uint64, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
