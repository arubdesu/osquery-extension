package fsscan

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// withMounts substitutes the kernel's mount table for one test.
func withMounts(t *testing.T, mounts ...mount) {
	t.Helper()
	saved := mountTable
	t.Cleanup(func() { mountTable = saved })
	mountTable = func() []mount { return mounts }
}

// TestAMountTheTableRefusesIsNotOpened: a directory at or below a network or userspace mount inside
// a home on other storage is refused from the mount table alone. The refused directories here do
// not exist, so an open would report absence.
func TestAMountTheTableRefusesIsNotOpened(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "local", "svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "share-notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := mount{point: filepath.VolumeName(home) + string(filepath.Separator)}
	share := mount{point: filepath.Join(home, "share"), refused: ErrNetworkFilesystem}
	fuse := mount{point: filepath.Join(home, "local", "svc", "node_modules"), refused: ErrUserspaceFilesystem}
	for name, testCase := range map[string]struct {
		mounts []mount
		rel    string
		want   ErrClass
	}{
		"the mount point":                      {[]mount{root, share}, "share", ClassNetworkFilesystem},
		"below the mount point":                {[]mount{root, share}, filepath.Join("share", "team", "svc"), ClassNetworkFilesystem},
		"a userspace mount inside a project":   {[]mount{root, fuse}, filepath.Join("local", "svc", "node_modules"), ClassUserspaceFilesystem},
		"beside the mounts":                    {[]mount{root, share, fuse}, filepath.Join("local", "svc"), ClassNone},
		"a name that starts with the mount's":  {[]mount{root, share}, "share-notes", ClassNone},
		"a local mount inside the network one": {[]mount{root, share, {point: filepath.Join(home, "share", "disk")}}, filepath.Join("share", "disk", "gone"), ClassAbsent},
		"a local mount over the network one":   {[]mount{root, share, {point: share.point}}, "share", ClassNetworkFilesystem},
		"a userspace mount in a network home":  {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, fuse}, filepath.Join("local", "svc", "node_modules"), ClassUserspaceFilesystem},
		"a local mount in a network home":      {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, {point: share.point}}, "share", ClassAbsent},
		"a network mount over a local one":     {[]mount{root, {point: share.point}, share}, "share", ClassNetworkFilesystem},
		"a userspace mount over a network one": {[]mount{root, share, {point: share.point, refused: ErrUserspaceFilesystem}}, "share", ClassNetworkFilesystem},
		"the same two in a network home": {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, share,
			{point: share.point, refused: ErrUserspaceFilesystem}}, "share", ClassUserspaceFilesystem},
		"an automount with nothing mounted":     {[]mount{root, {point: share.point, automount: true}}, "share", ClassNotMounted},
		"below an automount with nothing on it": {[]mount{root, {point: share.point, automount: true}}, filepath.Join("share", "svc"), ClassNotMounted},
		"a local disk an automount mounted":     {[]mount{root, {point: share.point, automount: true}, {point: share.point}}, "share", ClassAbsent},
		"an automounted share":                  {[]mount{root, {point: share.point, automount: true}, share}, "share", ClassNetworkFilesystem},
		"the home's own automount":              {[]mount{root, {point: home, automount: true}}, "local", ClassNotMounted},
		"the home's own automount, itself":      {[]mount{root, {point: home, automount: true}}, ".", ClassNotMounted},
		"a name of the map with shares below it": {[]mount{root, {point: filepath.Dir(home), automount: true},
			{point: filepath.Join(home, "share"), refused: ErrNetworkFilesystem}}, "local", ClassNotMounted},
		"a home that is the automount, with a share below it": {[]mount{root, {point: home, automount: true},
			{point: filepath.Join(home, "share"), refused: ErrNetworkFilesystem}}, ".", ClassNone},
		"the same name itself": {[]mount{root, {point: filepath.Dir(home), automount: true},
			{point: filepath.Join(home, "share"), refused: ErrNetworkFilesystem}}, ".", ClassNone},
		"the map the home is below":              {[]mount{root, {point: filepath.Dir(home), automount: true}}, "local", ClassNotMounted},
		"no table":                               {nil, filepath.Join("share", "svc"), ClassAbsent},
		"a table with no mount above the home":   {[]mount{share}, "share", ClassNetworkFilesystem},
		"the home on the network mount":          {[]mount{root, {point: home, refused: ErrNetworkFilesystem}}, "gone", ClassAbsent},
		"the home's parent on a network mount":   {[]mount{root, {point: filepath.Dir(home), refused: ErrNetworkFilesystem}}, "gone", ClassAbsent},
		"a second mount inside a network home":   {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, share}, "share", ClassAbsent},
		"the home itself, with a mount below it": {[]mount{root, share}, ".", ClassNone},
	} {
		t.Run(name, func(t *testing.T) {
			withMounts(t, testCase.mounts...)
			if err := ProbeProjectDir(home, testCase.rel); ClassifyError(err) != testCase.want {
				t.Errorf("ProbeProjectDir(%q) = %v (%s), want %q", testCase.rel, err, ClassifyError(err), testCase.want)
			}
		})
	}
}

// TestAHomeInAnotherFormIsMatched: a home with a parent reference or a doubled separator is compared
// in its clean form, with a table that has no root mount, as in a chroot, too.
func TestAHomeInAnotherFormIsMatched(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	withMounts(t, mount{point: filepath.Join(base, "other")}, mount{point: home, refused: ErrNetworkFilesystem})
	separator := string(filepath.Separator)
	for _, spelled := range []string{base + separator + separator + "alice", home + separator + ".." + separator + "alice"} {
		if err := refusedByMount(spelled, "svc"); err != nil {
			t.Errorf("a directory in the network home %q is refused: %v", spelled, err)
		}
	}
	withMounts(t, mount{point: home, automount: true})
	if !homeNotMounted(base + separator + separator + "alice") {
		t.Error("a home with a doubled separator on its own automount is taken for mounted")
	}
	withMounts(t, mount{point: home})
	if err := refusedByMount(home+separator+".."+separator+"..", "svc"); err != nil {
		t.Errorf("a directory no mount in the table is above is refused: %v", err)
	}
}

// TestParseMountInfo reads /proc/self/mountinfo's documented layout: optional fields before the
// separator, octal escapes in the mount point, and the filesystem types a probe refuses.
func TestParseMountInfo(t *testing.T) {
	table := strings.Join([]string{
		`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw`,
		`40 22 0:35 / /home/alice/nfs rw,relatime shared:20 master:3 - nfs files.example.com:/export rw,vers=3,hard`,
		`41 22 0:36 / /home/alice/nfs4 rw - nfs4 files.example.com:/ rw`,
		`42 22 0:37 / /home/alice/My\040Share\134x rw shared:9 - cifs //files.example.com/team rw`,
		`43 22 0:38 / /home/alice/smb rw - smb3 //files.example.com/a rw`,
		`44 22 0:39 / /home/alice/ceph rw - ceph 10.0.0.1:/ rw`,
		`45 22 0:40 / /home/alice/afs rw - afs none rw`,
		`46 22 0:41 / /home/alice/sshfs rw - fuse.sshfs alice@host:/srv rw`,
		`47 22 0:42 / /home/alice/fuse rw - fuse rclone rw`,
		`48 22 8:17 / /home/alice/ntfs rw - fuseblk /dev/sdb1 rw`,
		`55 22 0:49 / /home/alice/vm rw - virtiofs share rw`,
		`49 22 0:43 / /sys/fs/fuse/connections rw - fusectl fusectl rw`,
		`50 22 0:44 / /mnt/c rw - 9p drvfs rw`,
		`51 22 0:45 / /home/alice/auto rw - autofs systemd-1 rw`,
		"53 22 0:47 / /home/alice/Work\u00a0Drive rw - fuse.rclone remote: rw",
		"54 22 0:48 / /home/alice/odd\r\v\u2003name rw - nfs files:/odd rw",
		`too short`,
		`52 22 0:46 / /home/alice/no-separator rw shared:4 nfs files:/ rw`,
		``,
	}, "\n")
	want := map[string]error{"/home/alice/auto": nil, "/": nil, "/home/alice/nfs": ErrNetworkFilesystem, "/home/alice/nfs4": ErrNetworkFilesystem,
		`/home/alice/My Share\x`: ErrNetworkFilesystem, "/home/alice/smb": ErrNetworkFilesystem,
		"/home/alice/ceph": ErrNetworkFilesystem, "/home/alice/afs": ErrNetworkFilesystem,
		"/home/alice/sshfs": ErrUserspaceFilesystem, "/home/alice/fuse": ErrUserspaceFilesystem,
		"/home/alice/ntfs": ErrUserspaceFilesystem, "/home/alice/vm": ErrUserspaceFilesystem, "/sys/fs/fuse/connections": nil, "/mnt/c": nil,
		"/home/alice/Work\u00a0Drive":   ErrUserspaceFilesystem,
		"/home/alice/odd\r\v\u2003name": ErrNetworkFilesystem}
	mounts := parseMountInfo([]byte(table))
	if len(mounts) != len(want) {
		t.Errorf("%d mounts, want %d: %+v", len(mounts), len(want), mounts)
	}
	for _, entry := range mounts {
		if refused, known := want[entry.point]; !known || !errors.Is(entry.refused, refused) || (refused == nil) != (entry.refused == nil) {
			t.Errorf("%q refused %v, want %v (known %v)", entry.point, entry.refused, refused, known)
		}
	}
}

// TestTheMountTableIsReadOnceASecond: probes within mountCacheAge share one read, from several
// goroutines too, and a later one reads the table again.
func TestTheMountTableIsReadOnceASecond(t *testing.T) {
	reads := 0
	cache := &mountCache{read: func() []mount {
		reads++
		return []mount{{point: strconv.Itoa(reads)}}
	}}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if got := cache.table(); len(got) != 1 || got[0].point != "1" {
				t.Errorf("table = %+v, want the first read", got)
			}
		})
	}
	group.Wait()
	if reads != 1 {
		t.Errorf("%d reads, want one", reads)
	}
	cache.readAt = cache.readAt.Add(-mountCacheAge)
	if got := cache.table(); len(got) != 1 || got[0].point != "2" || reads != 2 {
		t.Errorf("table = %+v after %d reads, want the second", got, reads)
	}
}

// TestAnAutomountIsJudgedByWhatItMounted: an automounted share is in the table twice at one mount
// point, as the autofs trigger and as the share. It is refused as the share, and a trigger with
// nothing mounted on it is refused as not mounted.
func TestAnAutomountIsJudgedByWhatItMounted(t *testing.T) {
	const root, trigger, share = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"51 22 0:45 / /home/alice/nas rw,relatime shared:30 - autofs systemd-1 rw,fd=60,direct\n",
		"60 51 0:52 / /home/alice/nas rw,relatime shared:31 - nfs4 files.example.com:/export rw,hard\n"
	for name, testCase := range map[string]struct {
		table string
		want  error
	}{
		"mounted": {root + trigger + share, ErrNetworkFilesystem},
		"waiting": {root + trigger, errNotMounted},
		"waiting over a local mount": {root + "50 22 0:44 / /home/alice/nas rw - tmpfs tmpfs rw\n" +
			strings.Replace(trigger, "51 22", "51 50", 1), errNotMounted},
		"waiting over another automount's": {root + "50 22 0:44 / /home/alice/nas rw - tmpfs tmpfs rw\n" +
			strings.Replace(trigger, "51 22", "51 50", 1) + "52 51 0:53 / /home/alice/nas rw - tmpfs tmpfs rw\n" +
			strings.Replace(trigger, "51 22", "53 52", 1), errNotMounted},
		"waiting beside a hidden mount": {root + "30 22 8:2 / /home rw - ext4 /dev/sda2 rw\n" +
			"31 30 8:3 / /home/alice/nas rw - ext4 /dev/sda3 rw\n40 22 8:4 / /home rw - ext4 /dev/sda4 rw\n" +
			strings.Replace(trigger, "51 22", "51 40", 1), errNotMounted},
		"mounted over a local mount": {root + "50 22 0:44 / /home/alice/nas rw - tmpfs tmpfs rw\n" +
			strings.Replace(trigger, "51 22", "51 50", 1) + share, ErrNetworkFilesystem},
	} {
		mounts := parseMountInfo([]byte(testCase.table))
		// The table has Linux paths, and refusedByMount compares in the form of the system it runs on.
		for index := range mounts {
			mounts[index].point = filepath.FromSlash(mounts[index].point)
		}
		withMounts(t, mounts...)
		if got := refusedByMount("/home/alice", "nas/svc"); !errors.Is(got, testCase.want) {
			t.Errorf("%s: %v, want %v", name, got, testCase.want)
		}
	}
}

// TestSystemMountsAgreesWithTheProbe: the table this system reports has a mount above the test's
// home, and refuses nothing the probe opens there.
func TestSystemMountsAgreesWithTheProbe(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	mounts := systemMounts()
	if len(mounts) == 0 {
		t.Skip("this platform has no mount table to read")
	}
	if point, _ := mountsAt(runtime.GOOS, mounts, home); point == "" {
		t.Errorf("no mount in %+v is above %s", mounts, home)
	}
	if err := refusedByMount(home, "svc"); err != nil {
		t.Errorf("a directory the test made in its own home is refused: %v", err)
	}
}

// TestAMountIsFoundUnderItsOtherSpellings: macOS opens one folder by its name in another case, by
// either form of an accent, and with or without /System/Volumes/Data, so a mount is found under
// each. Other systems tell these names apart.
func TestAMountIsFoundUnderItsOtherSpellings(t *testing.T) {
	for name, testCase := range map[string]struct{ point, home, rel string }{
		"another case":                 {"/Users/alice/Team", "/Users/alice", "team/svc"},
		"the home in another case":     {"/Users/alice/Team", "/users/Alice", "Team"},
		"a letter that folds to two":   {"/Users/alice/Stra\u00dfe", "/Users/alice", "STRASSE/svc"},
		"a decomposed accent":          {"/Users/alice/Caf\u00e9", "/Users/alice", "Cafe\u0301/svc"},
		"a composed accent":            {"/Users/alice/Cafe\u0301", "/Users/alice", "caf\u00e9"},
		"listed on the Data volume":    {"/System/Volumes/Data/Users/alice/Team", "/Users/alice", "Team/svc"},
		"asked for on the Data volume": {"/Users/alice/Team", "/System/Volumes/Data/Users/alice", "Team"},
	} {
		mounts := []mount{{point: "/"}, {point: "/System/Volumes/Data"}, {point: testCase.point, refused: ErrNetworkFilesystem}}
		if got := refusedByMountFor("darwin", mounts, testCase.home, testCase.rel); !errors.Is(got, ErrNetworkFilesystem) {
			t.Errorf("%s: %v on macOS, want %v", name, got, ErrNetworkFilesystem)
		}
		if got := refusedByMountFor("linux", mounts, testCase.home, testCase.rel); got != nil {
			t.Errorf("%s: %v on Linux, want nil", name, got)
		}
	}
	beside := []mount{{point: "/"}, {point: "/System/Volumes/Data/Users/alice/Team", refused: ErrNetworkFilesystem}}
	if got := refusedByMountFor("darwin", beside, "/Users/alice", "Teams"); got != nil {
		t.Errorf("a folder beside the mount: %v, want nil", got)
	}
}

// TestAFileThatIsAMountIsNotOpened: a share can be mounted on a project's file. It is refused from
// the mount table, and a file below a mounted directory, whose directory was probed before, is not.
func TestAFileThatIsAMountIsNotOpened(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lock.hcl", "other.hcl"} {
		if err := os.WriteFile(filepath.Join(home, "svc", name), []byte("local"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := mount{point: filepath.VolumeName(home) + string(filepath.Separator)}
	onFile := mount{point: filepath.Join(home, "svc", "lock.hcl"), refused: ErrNetworkFilesystem}
	onDir := mount{point: filepath.Join(home, "svc"), refused: ErrNetworkFilesystem}
	for name, testCase := range map[string]struct {
		mounts []mount
		file   string
		want   ErrClass
	}{
		"the mounted file":            {[]mount{root, onFile}, "lock.hcl", ClassNetworkFilesystem},
		"in a folder that is a mount": {[]mount{root, {point: filepath.Join(home, "svc", "sub"), refused: ErrNetworkFilesystem}}, filepath.Join("sub", "lock.hcl"), ClassNetworkFilesystem},
		"a name that is not mounted": {[]mount{root, {point: filepath.Dir(home), automount: true}, {point: filepath.Join(home, "share")},
			{point: filepath.Join(home, "svc", "other")}}, filepath.Join("sub", "lock.hcl"), ClassNotMounted},
		"the file beside it":             {[]mount{root, onFile}, "other.hcl", ClassNone},
		"in a mounted directory":         {[]mount{root, onDir}, "lock.hcl", ClassNone},
		"in a home on the same storage":  {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, onFile}, "lock.hcl", ClassNone},
		"a local file mounted in a file": {[]mount{root, {point: onFile.point}}, "lock.hcl", ClassNone},
	} {
		withMounts(t, testCase.mounts...)
		if _, err := ReadProjectFile(home, "svc", testCase.file, ReadOpts{MaxSize: 10}); ClassifyError(err) != testCase.want {
			t.Errorf("%s: %v, want %q", name, err, testCase.want)
		}
	}
}

// TestAHomeOnAnAutomountThatIsNotMountedIsNotTouched: the home is left out before it is looked at,
// since looking is what mounts it. One that is mounted is looked at.
func TestAHomeOnAnAutomountThatIsNotMountedIsNotTouched(t *testing.T) {
	base := filepath.Join(t.TempDir(), "homes")
	rows := []map[string]string{{"username": "alice", "uid": "1000", "directory": filepath.Join(base, "alice")},
		{"username": "bob", "uid": "1001", "directory": filepath.Join(base, "bob")}}
	withMounts(t, mount{point: base, automount: true},
		mount{point: filepath.Join(base, "bob"), refused: ErrNetworkFilesystem})
	var touched []string
	found := homesFromUsers(rows, nil, func(path string) (os.FileInfo, error) {
		touched = append(touched, filepath.Base(path))
		return os.Lstat(t.TempDir())
	})
	if len(touched) != 1 || touched[0] != "bob" || len(found.Homes) != 1 || found.Homes[0].Name != "bob" {
		t.Errorf("touched %v, homes %+v, want bob's alone", touched, found.Homes)
	}
	if len(found.Skipped) != 1 || found.Skipped[0].Name != "alice" || found.Skipped[0].Code != OmittedHomeNotMounted ||
		found.Skipped[0].HomeUnusable {
		t.Errorf("skipped %+v, want alice as %s on a row of its own", found.Skipped, OmittedHomeNotMounted)
	}
}

// TestAShareHiddenByAnAutomountDoesNotOpenIt: a share below a name of an automount's map shows that
// the automounter made the name's folder only when it is mounted on the automount. One that an
// earlier filesystem there had is hidden, and the name is not mounted.
func TestAShareHiddenByAnAutomountDoesNotOpenIt(t *testing.T) {
	const below = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 20 0:40 / /homes rw - tmpfs tmpfs rw\n" +
		"40 30 0:45 / /homes rw - autofs auto.homes rw,fd=6,indirect\n"
	for name, test := range map[string]struct {
		share string
		want  error
	}{
		"hidden":  {"31 30 0:41 / /homes/alice/share rw - tmpfs tmpfs rw\n", errNotMounted},
		"mounted": {"41 40 0:41 / /homes/alice/share rw - nfs4 files:/a rw\n", nil},
	} {
		if got := refusedByMountFor("linux", parseMountInfo([]byte(below+test.share)), "/homes/alice", "."); !errors.Is(got, test.want) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}
