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

// hardLinkCountFile is hardLinkCount for an already-open handle. The rooted
// read/write paths use this so the link count describes the exact inode they
// opened, not whatever a path resolves to a moment later.
func hardLinkCountFile(f *os.File) (uint64, bool) {
	info, err := f.Stat()
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
