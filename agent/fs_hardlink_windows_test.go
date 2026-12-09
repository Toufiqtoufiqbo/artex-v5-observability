//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sys/windows"
)

// Phase 2.2 follow-up: the hard-link write guard must fail closed when the link
// count cannot be read. A file held open for write without read sharing makes
// the inspection open fail while the later write still succeeds, so a
// fail-open guard would truncate the outside inode through the in-workspace
// link.
func TestFsContainmentWriteBlocksHardLinkWhenLinkCountUnavailable(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Link(secret, link); err != nil {
		t.Fatalf("hard links unavailable: %v", err)
	}

	name, err := windows.UTF16PtrFromString(secret)
	if err != nil {
		t.Fatal(err)
	}
	// Share write/delete but not read: the write tool can still open the
	// inode, while any read-based link-count inspection is denied.
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("hold outside file for write: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = windows.CloseHandle(h)
		}
	}()

	tc := &actool.ToolContext{WorkingDir: root}
	res := callContained(t, fsContainedTool{actool.NewWrite()}, map[string]any{
		"file_path": "link.txt", "content": "PWNED",
	}, tc)
	if !res.IsError || (!strings.Contains(res.Flatten(), "hard link") && !strings.Contains(res.Flatten(), "inspect")) {
		t.Fatalf("write through an unreadable hard link must be refused, res=%+v", res)
	}

	closed = true
	if err := windows.CloseHandle(h); err != nil {
		t.Fatalf("close outside handle: %v", err)
	}
	got, err := os.ReadFile(secret)
	if err != nil || string(got) != "ORIGINAL" {
		t.Fatalf("outside file modified through hard link: %q err=%v", got, err)
	}
}
