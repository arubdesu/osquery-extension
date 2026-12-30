package fsscan

import (
	"errors"
	"os"
	"path/filepath"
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
		"the mount point":                        {[]mount{root, share}, "share", ClassNetworkFilesystem},
		"below the mount point":                  {[]mount{root, share}, filepath.Join("share", "team", "svc"), ClassNetworkFilesystem},
		"a userspace mount inside a project":     {[]mount{root, fuse}, filepath.Join("local", "svc", "node_modules"), ClassUserspaceFilesystem},
		"beside the mounts":                      {[]mount{root, share, fuse}, filepath.Join("local", "svc"), ClassNone},
		"a name that starts with the mount's":    {[]mount{root, share}, "share-notes", ClassNone},
		"a local mount inside the network one":   {[]mount{root, share, {point: filepath.Join(home, "share", "disk")}}, filepath.Join("share", "disk", "gone"), ClassAbsent},
		"a local mount over the network one":     {[]mount{root, share, {point: share.point}}, "share", ClassAbsent},
		"a userspace mount in a network home":    {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, fuse}, filepath.Join("local", "svc", "node_modules"), ClassUserspaceFilesystem},
		"a local mount in a network home":        {[]mount{root, {point: home, refused: ErrNetworkFilesystem}, {point: share.point}}, "share", ClassAbsent},
		"a network mount over a local one":       {[]mount{root, {point: share.point}, share}, "share", ClassAbsent},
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
	want := map[string]error{"/": nil, "/home/alice/nfs": ErrNetworkFilesystem, "/home/alice/nfs4": ErrNetworkFilesystem,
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
// nothing mounted on it is left for the probe.
func TestAnAutomountIsJudgedByWhatItMounted(t *testing.T) {
	const root, trigger, share = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"51 22 0:45 / /home/alice/nas rw,relatime shared:30 - autofs systemd-1 rw,fd=60,direct\n",
		"60 51 0:52 / /home/alice/nas rw,relatime shared:31 - nfs4 files.example.com:/export rw,hard\n"
	for name, testCase := range map[string]struct {
		table string
		want  error
	}{
		"mounted": {root + trigger + share, ErrNetworkFilesystem},
		"waiting": {root + trigger, nil},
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
	if mountAt(mounts, home).point == "" {
		t.Errorf("no mount in %+v is above %s", mounts, home)
	}
	if err := refusedByMount(home, "svc"); err != nil {
		t.Errorf("a directory the test made in its own home is refused: %v", err)
	}
}
