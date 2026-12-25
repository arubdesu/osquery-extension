//go:build windows

package fsscan

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestOpenBeneathRefusesAJunctionAtAnyComponent: a junction is refused wherever it sits in the
// path, including one whose target stays inside the base, which os.Root on its own would
// follow. The refusal classifies as refused_path, the Windows counterpart of ELOOP.
func TestOpenBeneathRefusesAJunctionAtAnyComponent(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "real", "proj", "go.mod"), "module x\n")
	testutil.Junction(t, filepath.Join(home, "linked"), filepath.Join(home, "real"))

	for _, rel := range []string{
		filepath.Join("linked", "proj", "go.mod"), // the junction is an intermediate component
		"linked", // the junction is the final component
	} {
		file, err := OpenBeneath(home, rel)
		if err == nil {
			_ = file.Close()
			t.Errorf("OpenBeneath(%q) followed a junction", rel)
			continue
		}
		if class := ClassifyError(err); class != ClassRefusedPath {
			t.Errorf("OpenBeneath(%q) = %v (%s), want refused_path", rel, err, class)
		}
	}
	if err := ProbeProjectDir(home, filepath.Join("linked", "proj")); ClassifyError(err) != ClassRefusedPath {
		t.Errorf("ProbeProjectDir through a junction = %v, want refused_path", err)
	}
}

// TestOpenBeneathRefusesAJunctionedBase: a base directory that is itself a junction is refused,
// so a profile swapped for a junction cannot root every read at the junction's target.
func TestOpenBeneathRefusesAJunctionedBase(t *testing.T) {
	root := t.TempDir()
	testutil.WriteFile(t, filepath.Join(root, "elsewhere", "file"), "x")
	testutil.Junction(t, filepath.Join(root, "home"), filepath.Join(root, "elsewhere"))
	file, err := OpenBeneath(filepath.Join(root, "home"), "file")
	if err == nil {
		_ = file.Close()
		t.Fatal("OpenBeneath rooted a read at a junctioned base")
	}
	if !strings.Contains(err.Error(), "reparse point") {
		t.Errorf("err = %v, want a reparse-point refusal", err)
	}
}

// TestOpenBeneathRefusesASymlink: a symlink is a reparse point too. Creating one needs
// SeCreateSymbolicLinkPrivilege or Developer Mode, so the test is skipped without it.
func TestOpenBeneathRefusesASymlink(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "real", "go.mod"), "module x\n")
	if err := os.Symlink(filepath.Join(home, "real"), filepath.Join(home, "linked")); err != nil {
		t.Skipf("creating a symlink needs a privilege this account lacks: %v", err)
	}
	if _, err := OpenBeneath(home, filepath.Join("linked", "go.mod")); ClassifyError(err) != ClassRefusedPath {
		t.Errorf("OpenBeneath through a symlink = %v, want refused_path", err)
	}
}

// TestReadProjectFileRefusesAHardLinkOnWindows: an NTFS hard link reports more than one link
// from GetFileInformationByHandle, and RefuseHardLinks refuses it.
func TestReadProjectFileRefusesAHardLinkOnWindows(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "elsewhere.mod"), "module x\n")
	if err := os.MkdirAll(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(home, "elsewhere.mod"), filepath.Join(home, "proj", "go.mod")); err != nil {
		t.Skipf("hard links unavailable on this volume: %v", err)
	}
	_, err := ReadProjectFile(home, "proj", "go.mod", ReadOpts{MaxSize: 1 << 20, RefuseHardLinks: true})
	if ClassifyError(err) != ClassHardLink {
		t.Errorf("ReadProjectFile on a hard link = %v, want hard_link", err)
	}
}

// TestAnOrdinaryFileIsNotACloudPlaceholder runs the real attribute check on a local file.
func TestAnOrdinaryFileIsNotACloudPlaceholder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "go.mod")
	testutil.WriteFile(t, path, "module x\n")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if placeholder, err := IsCloudPlaceholder(file); err != nil || placeholder {
		t.Errorf("IsCloudPlaceholder on a local file = %v, %v, want false", placeholder, err)
	}
}

// TestRoamingAppDataForTheCurrentAccount reads the running account's own hive, which is mounted
// because the account is logged on, and checks the answer against its profile.
func TestRoamingAppDataForTheCurrentAccount(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path, redirected, ok := RoamingAppDataFor(user.User.Sid.String(), profile)
	if !ok || path == "" {
		t.Fatalf("RoamingAppDataFor the current account = %q, %v, %v, want a location", path, redirected, ok)
	}
	if !redirected && !strings.EqualFold(filepath.Clean(path), filepath.Join(profile, defaultRoamingPath)) {
		t.Errorf("an unredirected location = %q, want %q", path, filepath.Join(profile, defaultRoamingPath))
	}
}

// TestReadLinkBeneathIsUnsupportedOnWindows: Windows has no link reader here, so snap
// resolution, which is Linux only, and go_modules' one-hop follow of a symlinked module file
// both decline there. With its directory present it reports unsupported rather than an error
// about the path.
func TestReadLinkBeneathIsUnsupportedOnWindows(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "snap"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLinkBeneath(home, "snap", "current"); ClassifyError(err) != ClassUnsupported {
		t.Errorf("ReadLinkBeneath on Windows = %v (%s), want unsupported", err, ClassifyError(err))
	}
}

// TestAFileAsAnIntermediateComponentIsRefused: a path through a regular file is refused, as
// ENOTDIR is on POSIX, rather than read as absence, so a ~/.codex that is a file is reported.
func TestAFileAsAnIntermediateComponentIsRefused(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "codex"), "not a directory")
	_, err := OpenBeneath(home, filepath.Join("codex", "config.toml"))
	if got := ClassifyError(err); got != ClassRefusedPath {
		t.Errorf("a path through a file = %v (%s), want refused_path", err, got)
	}
}

// TestReparseAttributesMatchWindows: the attribute values providerReparsePoint writes out are the
// ones golang.org/x/sys/windows defines, and its placeholder set is the one IsCloudPlaceholder
// reads.
func TestReparseAttributesMatchWindows(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want uint32
	}{
		{"directory", fileAttributeDirectory, windows.FILE_ATTRIBUTE_DIRECTORY},
		{"offline", fileAttributeOffline, windows.FILE_ATTRIBUTE_OFFLINE},
		{"recall on open", fileAttributeRecallOnOpen, windows.FILE_ATTRIBUTE_RECALL_ON_OPEN},
		{"recall on data access", fileAttributeRecallOnDataAccess, windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS},
		{"placeholder set", fileAttributeRecallOnOpen | fileAttributeRecallOnDataAccess | fileAttributeOffline,
			cloudPlaceholderFlags},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, tc.got, tc.want)
		}
	}
}

// skipUnlessNTFS ends a test whose reparse point could not be made at path. It fails the test on
// NTFS, which has reparse points, and in GitHub Actions, whose go test output does not show a skip.
// It skips the test on any other filesystem.
func skipUnlessNTFS(t *testing.T, path, format string, args ...any) {
	t.Helper()
	filesystem, err := volumeFilesystem(path)
	if err != nil {
		t.Logf("reading the filesystem name of the volume: %v", err)
	}
	if strings.EqualFold(filesystem, "NTFS") || os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// volumeFilesystem returns the name of the filesystem on the volume path is on, such as NTFS.
func volumeFilesystem(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	root := make([]uint16, windows.MAX_LONG_PATH)
	if err := windows.GetVolumePathName(name, &root[0], uint32(len(root))); err != nil {
		return "", err
	}
	filesystem := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformation(&root[0], nil, 0, nil, nil, nil, &filesystem[0],
		uint32(len(filesystem))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(filesystem), nil
}

// wslSymlink makes path a WSL symbolic link to target in the version 1 form WSL's own tests write:
// a file whose content is the target and whose reparse point has IO_REPARSE_TAG_LX_SYMLINK and the
// version as its data (test/windows/wsl/DrvFsTests.cpp in microsoft/WSL). Where it cannot be
// set, skipUnlessNTFS decides whether the test fails or is skipped.
func wslSymlink(t *testing.T, path, target string) {
	t.Helper()
	testutil.WriteFile(t, path, target)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(handle) }()
	// REPARSE_DATA_BUFFER: the tag, the data's length, two reserved bytes, then the data.
	buffer := binary.LittleEndian.AppendUint32(nil, tagLXSymlink)
	buffer = binary.LittleEndian.AppendUint16(buffer, 4)
	buffer = binary.LittleEndian.AppendUint16(buffer, 0)
	buffer = binary.LittleEndian.AppendUint32(buffer, 1)
	var returned uint32
	if err := windows.DeviceIoControl(handle, windows.FSCTL_SET_REPARSE_POINT, &buffer[0],
		uint32(len(buffer)), nil, 0, &returned, nil); err != nil {
		skipUnlessNTFS(t, path, "setting a WSL symbolic link's reparse point failed: %v", err)
	}
}

// TestAWSLSymlinkIsALink: a WSL symbolic link, which has no directory attribute, is refused as a
// link rather than reported as stored with a cloud provider, at a middle or final component, and a
// listing counts it as a link rather than skipping it as a file.
func TestAWSLSymlinkIsALink(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "d", "real", "go.mod"), "module x\n")
	wslSymlink(t, filepath.Join(home, "d", "linked"), "real")

	for _, rel := range []string{filepath.Join("d", "linked"), filepath.Join("d", "linked", "go.mod")} {
		file, err := OpenBeneath(home, rel)
		if err == nil {
			_ = file.Close()
		}
		if class := ClassifyError(err); class != ClassRefusedPath {
			t.Errorf("OpenBeneath(%q) = %v (%s), want refused_path", rel, err, class)
		}
	}
	names, links, truncated, err := ListSubdirNames(home, "d", 10)
	if err != nil || truncated || links != 1 || len(names) != 1 || names[0] != "real" {
		t.Errorf("ListSubdirNames = %v, %d links, %v, %v, want real and 1 link", names, links,
			truncated, err)
	}
}

// TestReparseTagIsReadFromLstatAndAListing: the os.FileInfo os.Root.Lstat and a directory listing
// return for a junction has the ReparseTag field reparseTag reads, so a Go release without it
// fails here rather than refusing every provider's file as a link.
func TestReparseTagIsReadFromLstatAndAListing(t *testing.T) {
	home := t.TempDir()
	testutil.WriteFile(t, filepath.Join(home, "real", "file"), "x")
	if err := os.Mkdir(filepath.Join(home, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Not testutil.Junction, which skips the test wherever mklink fails.
	link := filepath.Join(home, "d", "linked")
	if output, err := exec.Command("cmd", "/c", "mklink", "/J", link,
		filepath.Join(home, "real")).CombinedOutput(); err != nil {
		skipUnlessNTFS(t, home, "mklink /J failed: %v: %s", err, output)
	}
	root, err := os.OpenRoot(filepath.Join(home, "d"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat("linked")
	if err != nil {
		t.Fatal(err)
	}
	if tag := reparseTag(info); tag != tagMountPoint {
		t.Errorf("Lstat: reparseTag(%T) = %#x, want %#x", info, tag, uint32(tagMountPoint))
	}
	entries, err := os.ReadDir(filepath.Join(home, "d"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("ReadDir = %d entries, %v", len(entries), err)
	}
	if info, err = entries[0].Info(); err != nil {
		t.Fatal(err)
	}
	if tag := reparseTag(info); tag != tagMountPoint {
		t.Errorf("ReadDir: reparseTag(%T) = %#x, want %#x", info, tag, uint32(tagMountPoint))
	}
}

// TestExpandProfileVars: %USERPROFILE% is substituted as a prefix in any case, and a value with
// another variable, a variable anywhere else, a relative path or a ".." names no location this
// can determine. A UNC value is kept for the caller's containment check to refuse.
func TestExpandProfileVars(t *testing.T) {
	const profile = `C:\Users\alice`
	for _, tc := range []struct{ raw, want string }{
		{`%USERPROFILE%\AppData\Roaming`, `C:\Users\alice\AppData\Roaming`},
		{`%userprofile%\AppData\Roaming`, `C:\Users\alice\AppData\Roaming`},
		{`%USERPROFILE%/AppData/Roaming`, `C:\Users\alice\AppData\Roaming`},
		{`D:\Data\alice\AppData`, `D:\Data\alice\AppData`},
		{`\\server\share\alice\AppData`, `\\server\share\alice\AppData`},
		// Anywhere but the start is not where Windows writes it.
		{`C:\x\%USERPROFILE%\AppData`, ""},
		{"\u0131" + `%USERPROFILE%\AppData`, ""},
		{`%HOMEPATH%\AppData\Roaming`, ""},
		{`%USERPROFILE%\..\bob\AppData`, ""},
		{`%USERPROFILE%/../bob/AppData`, ""},
		{`AppData\Roaming`, ""},
	} {
		if got := expandProfileVars(tc.raw, profile); got != tc.want {
			t.Errorf("expandProfileVars(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// TestPrivilegedOwner: LocalSystem, BUILTIN\Administrators and TrustedInstaller pass an owner
// check for any account, and another SID does not.
func TestPrivilegedOwner(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-18":     true,
		"S-1-5-32-544": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
		"S-1-5-32-545":        false, // BUILTIN\Users
		"S-1-5-21-1-2-3-1001": false,
		"":                    false,
	} {
		if got := privilegedOwner(sid); got != want {
			t.Errorf("privilegedOwner(%q) = %v, want %v", sid, got, want)
		}
	}
}

// TestReadBoundedUnderChecksTheOwnerSID: a file the test creates reads for the process user's
// SID and is refused for another account's, unless its owner is privileged. A runner account
// can be an administrator, which makes new files Administrators-owned, so the actual owner is
// read and the assertion follows it.
func TestReadBoundedUnderChecksTheOwnerSID(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "f.json")
	testutil.WriteFile(t, path, `{}`)
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tokenUser.User.Sid.String()
	if privilegedOwner(me) {
		t.Skip("the test runs as a privileged account, which every owner check passes")
	}
	// Required rather than skipped on failure, so this test always exercises the match against
	// the account's own SID and the refusal of another.
	if err := testutil.OwnAsTestAccount(base); err != nil {
		t.Fatalf("giving the fixture to the test account: %v", err)
	}
	if owner := fileOwner(t, path); owner != me {
		t.Fatalf("the fixture is owned by %s, want the test account %s", owner, me)
	}
	if _, err := ReadBoundedUnder(base, "f.json", ReadOpts{MaxSize: 1024, OwnerUID: me}); err != nil {
		t.Errorf("a file owned by the expected SID must read: %v", err)
	}
	_, err = ReadBoundedUnder(base, "f.json", ReadOpts{MaxSize: 1024, OwnerUID: "S-1-5-21-1-2-3-1001"})
	if !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("expected ErrOwnerMismatch, got %v", err)
	}
	if got := ClassifyError(err); got != ClassOwnerMismatch {
		t.Errorf("ClassifyError = %q, want %q", got, ClassOwnerMismatch)
	}
}

// TestReadBoundedUnderReadsAPrivilegedOwnersFile: a file a privileged group owns, as a file an
// elevated administrator creates is, reads for any account.
func TestReadBoundedUnderReadsAPrivilegedOwnersFile(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "f.json")
	testutil.WriteFile(t, path, `{}`)
	if owner := fileOwner(t, path); !privilegedOwner(owner) {
		t.Skipf("the fixture is owned by %s, not a privileged owner", owner)
	}
	if _, err := ReadBoundedUnder(base, "f.json", ReadOpts{MaxSize: 1024,
		OwnerUID: "S-1-5-21-1-2-3-1001"}); err != nil {
		t.Errorf("a file a privileged owner holds must read for any account: %v", err)
	}
}

// fileOwner returns the SID that owns path.
func fileOwner(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	return owner.String()
}
