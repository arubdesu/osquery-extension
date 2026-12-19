package munki

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//go:embed test_ManagedInstallReport.plist
var testManagedInstallReport []byte

//go:embed test_ManagedInstallReport_munki7.plist
var testManagedInstallReportMunki7 []byte

//go:embed test_ManagedInstallReport_with_pending.plist
var testManagedInstallReportWithPending []byte

//go:embed test_ManagedInstallReport_with_problem_installs.plist
var testManagedInstallReportWithProblemInstalls []byte

// withReportPath points the live report and the archive directory at a temporary directory,
// so no test reads the real /Library/Managed Installs on the Mac that runs it.
func withReportPath(t *testing.T) string {
	t.Helper()
	originalReport, originalArchive := reportPath, archiveDir
	dir := t.TempDir()
	reportPath = filepath.Join(dir, "ManagedInstallReport.plist")
	archiveDir = filepath.Join(dir, "Archives")
	t.Cleanup(func() {
		reportPath, archiveDir = originalReport, originalArchive
	})
	return reportPath
}

// writeArchivedReport writes contents to name in archiveDir and sets its modification time to
// age before now, as Munki's rename keeps the modification time of the run that wrote it.
func writeArchivedReport(t *testing.T, name string, contents []byte, age time.Duration) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(archiveDir, 0755))
	path := filepath.Join(archiveDir, name)
	require.NoError(t, os.WriteFile(path, contents, 0600))
	modified := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(path, modified, modified))
	return path
}

func TestMunkiInstallsGenerate(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReport, 0600)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	if err != nil {
		t.Fatal(err)
	}
	expectedRows := []map[string]string{
		{
			"installed_version":  "105.0.5195.125",
			"version_to_install": "",
			"installed":          "true",
			"name":               "Google Chrome",
			"end_time":           "2022-09-22 11:53:01 +0000",
			"display_name":       "Google Chrome Display Name",
			"report_path":        path,
		},
		{
			"installed_version":  "",
			"version_to_install": "1.1.8.90000",
			"installed":          "false",
			"name":               "Nudge",
			"end_time":           "2022-09-22 11:53:01 +0000",
			"display_name":       "Nudge Display Name",
			"report_path":        path,
		},
	}

	assert.Equal(t, rows, expectedRows, "Output rows are not equal")

}

func TestMunkiInstallsGenerateMunki7(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReportMunki7, 0600)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	if err != nil {
		t.Fatal(err)
	}
	expectedRows := []map[string]string{
		{
			"installed_version":  "128.0.6613.113",
			"version_to_install": "",
			"installed":          "true",
			"name":               "Google Chrome",
			"end_time":           "2025-07-28 20:09:58 +0000",
			"display_name":       "Google Chrome",
			"report_path":        path,
		},
	}

	assert.Equal(t, rows, expectedRows, "Munki 7 output rows are not equal")
}

func TestMunkiInfoGenerateMunki7(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReportMunki7, 0600)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	if err != nil {
		t.Fatal(err)
	}
	expectedRows := []map[string]string{
		{
			"start_time":       "2025-07-28 20:08:30 +0000",
			"end_time":         "2025-07-28 20:09:58 +0000",
			"console_user":     "TestUser",
			"version":          "7.0.0",
			"success":          "true",
			"errors":           "",
			"warnings":         "",
			"problem_installs": "",
			"manifest_name":    "test-manifest",
			"report_path":      path,
		},
	}

	assert.Equal(t, rows, expectedRows, "Munki 7 info output rows are not equal")
}

func TestMunkiInstallsGenerateWithPendingVersions(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReportWithPending, 0600)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	if err != nil {
		t.Fatal(err)
	}

	// Verify we got all 3 items
	assert.Len(t, rows, 3, "Expected 3 rows")

	// Test installed item (no version_to_install)
	assert.Equal(t, "GoogleChrome", rows[0]["name"])
	assert.Equal(t, "true", rows[0]["installed"])
	assert.Equal(t, "130.0.6723.116", rows[0]["installed_version"])
	assert.Equal(t, "", rows[0]["version_to_install"], "Installed item should have empty version_to_install")

	// Test first pending item (1Password)
	assert.Equal(t, "1Password", rows[1]["name"])
	assert.Equal(t, "false", rows[1]["installed"])
	assert.Equal(t, "", rows[1]["installed_version"])
	assert.Equal(t, "8.10.44", rows[1]["version_to_install"], "Pending 1Password should have version_to_install")

	// Test second pending item (Slack)
	assert.Equal(t, "Slack", rows[2]["name"])
	assert.Equal(t, "false", rows[2]["installed"])
	assert.Equal(t, "", rows[2]["installed_version"])
	assert.Equal(t, "4.47.72", rows[2]["version_to_install"], "Pending Slack should have version_to_install")
}

// Munki records ProblemInstalls as the managed install dicts of items it could
// not install, so the report must still decode when the array holds dicts
// rather than strings.
func TestMunkiInfoGenerateWithProblemInstalls(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReportWithProblemInstalls, 0600)
	require.NoError(t, err)

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)

	expectedRows := []map[string]string{
		{
			"start_time":       "2026-02-11 09:14:03 +0000",
			"end_time":         "2026-02-11 09:14:52 +0000",
			"console_user":     "Foo",
			"version":          "6.6.1.4682",
			"success":          "true",
			"errors":           "",
			"warnings":         "Could not retrieve managed install primary manifest",
			"problem_installs": "Slack;Zoom",
			"manifest_name":    "e388bb34-ea80-49e2-8d79-da164f8bf9af",
			"report_path":      path,
		},
	}

	assert.Equal(t, expectedRows, rows, "Problem install output rows are not equal")
}

// A report with dict entries in ProblemInstalls must not break munki_installs
// either, since both tables decode the same report.
func TestMunkiInstallsGenerateWithProblemInstalls(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, testManagedInstallReportWithProblemInstalls, 0600)
	require.NoError(t, err)

	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)

	require.Len(t, rows, 3)
	assert.Equal(t, "GoogleChrome", rows[0]["name"])
	assert.Equal(t, "Slack", rows[1]["name"])
	assert.Equal(t, "Zoom", rows[2]["name"])
}

func TestMunkiInstallsColumnsIncludesVersionToInstall(t *testing.T) {
	columns := MunkiInstallsColumns()

	// Find version_to_install column
	found := false
	for _, col := range columns {
		if col.Name == "version_to_install" {
			found = true
			break
		}
	}
	assert.True(t, found, "MunkiInstallsColumns should include version_to_install")
}

func TestMunkiInfoColumns(t *testing.T) {
	assert.Equal(t, []table.ColumnDefinition{
		table.TextColumn("version"),
		table.TextColumn("start_time"),
		table.TextColumn("end_time"),
		table.TextColumn("success"),
		table.TextColumn("errors"),
		table.TextColumn("warnings"),
		table.TextColumn("console_user"),
		table.TextColumn("problem_installs"),
		table.TextColumn("manifest_name"),
		table.TextColumn("report_path"),
	}, MunkiInfoColumns())
}

func TestMunkiInstallsColumns(t *testing.T) {
	assert.Equal(t, []table.ColumnDefinition{
		table.TextColumn("installed_version"),
		table.TextColumn("version_to_install"),
		table.TextColumn("installed"),
		table.TextColumn("name"),
		table.TextColumn("end_time"),
		table.TextColumn("display_name"),
		table.TextColumn("report_path"),
	}, MunkiInstallsColumns())
}

func TestMunkiInfoGenerateMissingReport(t *testing.T) {
	withReportPath(t)
	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, rows)
}

func TestMunkiInstallsGenerateMissingReport(t *testing.T) {
	withReportPath(t)
	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, rows)
}

func TestLoadMunkiReportInvalidPlist(t *testing.T) {
	path := withReportPath(t)
	err := os.WriteFile(path, []byte("not plist"), 0600)
	require.NoError(t, err)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	assert.Error(t, err)
	assert.NotNil(t, report)
	assert.Equal(t, path, gotPath)
	assert.ErrorContains(t, err, "decode ManagedInstallReport plist")
}

// inProgressReport is the live report as Munki saves it during a run: StartTime is recorded, and
// EndTime is not, because Munki records EndTime only in the save that finishes the run.
var inProgressReport = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ManagedInstallVersion</key>
	<string>7.0.1</string>
	<key>StartTime</key>
	<date>2026-12-18T10:00:00Z</date>
</dict>
</plist>
`)

// A live report with no EndTime is a run in progress, so the newest archive within the age bound
// answers instead, even though the live report decodes.
func TestLoadMunkiReportLiveInProgressArchiveWins(t *testing.T) {
	withReportPath(t)
	require.NoError(t, os.WriteFile(reportPath, inProgressReport, 0600))
	archived := writeArchivedReport(t, "ManagedInstallReport-2025-07-28-200958.plist", testManagedInstallReportMunki7, time.Hour)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, archived, gotPath)
	assert.Equal(t, "2025-07-28 20:09:58 +0000", report.EndTime.String())

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, archived, rows[0]["report_path"])
	assert.Equal(t, "7.0.0", rows[0]["version"])
}

// installOnlyInProgressReport is the live report as an install-only run saves it mid-run: the
// run reads the previous report first, so the new StartTime sits beside the previous run's
// EndTime.
var installOnlyInProgressReport = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>EndTime</key>
	<date>2026-12-18T09:05:00Z</date>
	<key>ManagedInstallVersion</key>
	<string>7.0.1</string>
	<key>StartTime</key>
	<date>2026-12-18T10:00:00Z</date>
</dict>
</plist>
`)

// A live report whose EndTime is before its StartTime is an install-only run in progress, so the
// newest archive within the age bound answers, as it does for a live report with no EndTime.
func TestLoadMunkiReportLiveInstallOnlyInProgressArchiveWins(t *testing.T) {
	withReportPath(t)
	require.NoError(t, os.WriteFile(reportPath, installOnlyInProgressReport, 0600))
	archived := writeArchivedReport(t, "ManagedInstallReport-2025-07-28-200958.plist", testManagedInstallReportMunki7, time.Hour)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, archived, gotPath)
	assert.Equal(t, "7.0.0", report.ManagedInstallVersion)
	assert.Equal(t, "2025-07-28 20:09:58 +0000", report.EndTime.String())
}

// A live report with no EndTime and no usable archive is returned as it is, so the table still
// shows the run in progress rather than nothing.
func TestLoadMunkiReportLiveInProgressNoArchive(t *testing.T) {
	path := withReportPath(t)
	require.NoError(t, os.WriteFile(path, inProgressReport, 0600))
	writeArchivedReport(t, "ManagedInstallReport-2025-07-28-200958.plist", testManagedInstallReportMunki7, archiveMaxAge+time.Hour)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, path, gotPath)
	assert.Equal(t, "7.0.1", report.ManagedInstallVersion)
	assert.Equal(t, "", report.EndTime.String())

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, path, rows[0]["report_path"])
	assert.Equal(t, "2026-12-18 10:00:00 +0000", rows[0]["start_time"])
	assert.Equal(t, "", rows[0]["end_time"])
}

// A live report with an EndTime is a finished run, so it wins even when the archive holds a file
// modified after it.
func TestLoadMunkiReportLivePresent(t *testing.T) {
	path := withReportPath(t)
	require.NoError(t, os.WriteFile(path, testManagedInstallReport, 0600))
	writeArchivedReport(t, "ManagedInstallReport-2025-07-28-200958.plist", testManagedInstallReportMunki7, 0)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, path, gotPath)
	assert.Equal(t, "2022-09-22 11:53:01 +0000", report.EndTime.String())
}

// With the live report absent, as it is for the length of every Munki run, the most recently
// modified archive answers. The file names are deliberately in the opposite order to the
// modification times, because the modification time dates the run.
func TestMunkiInfoGenerateLiveAbsentNewestArchiveWins(t *testing.T) {
	withReportPath(t)
	writeArchivedReport(t, "ManagedInstallReport-2099-01-01-000000.plist", testManagedInstallReport, 3*time.Hour)
	newest := writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReportMunki7, time.Hour)
	writeArchivedReport(t, "ManagedInstallReport-2000-01-02-000000.plist", testManagedInstallReportWithPending, 2*time.Hour)
	// Files that do not match Munki's archive naming are ignored, however new.
	writeArchivedReport(t, "ManagedInstallReport.plist", testManagedInstallReportWithProblemInstalls, 0)
	writeArchivedReport(t, "ManagedInstallReport-2000-01-03-000000.plist.bak", testManagedInstallReportWithProblemInstalls, 0)

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "7.0.0", rows[0]["version"])
	assert.Equal(t, "2025-07-28 20:09:58 +0000", rows[0]["end_time"])
	assert.Equal(t, newest, rows[0]["report_path"])

	installs, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, installs, 1)
	assert.Equal(t, "Google Chrome", installs[0]["name"])
	assert.Equal(t, newest, installs[0]["report_path"])
}

// An archive older than archiveMaxAge means Munki has not completed a run for that long, so it
// does not stand in for the live report.
func TestMunkiInfoGenerateLiveAbsentArchiveTooOld(t *testing.T) {
	withReportPath(t)
	writeArchivedReport(t, "ManagedInstallReport-2025-07-28-200958.plist", testManagedInstallReportMunki7, archiveMaxAge+time.Hour)

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, rows)
}

// No live report and an archive directory with no reports in it returns no rows, as a Mac
// without Munki does.
func TestMunkiInstallsGenerateNeitherLiveNorArchive(t *testing.T) {
	withReportPath(t)
	require.NoError(t, os.MkdirAll(archiveDir, 0755))
	require.NoError(t, os.Mkdir(filepath.Join(archiveDir, "ManagedInstallReport-2000-01-01-000000.plist"), 0755))

	rows, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, rows)

	info, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, info)
}

// A newest archive that does not decode is an error, not a silent fall through to an older one.
func TestLoadMunkiReportArchiveInvalidPlist(t *testing.T) {
	withReportPath(t)
	writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReport, 2*time.Hour)
	newest := writeArchivedReport(t, "ManagedInstallReport-2000-01-02-000000.plist", []byte("not plist"), time.Hour)

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	assert.NotNil(t, report)
	assert.Equal(t, newest, gotPath)
	assert.ErrorContains(t, err, "decode ManagedInstallReport plist")
}

func TestNewestArchivedReportNoBound(t *testing.T) {
	withReportPath(t)
	path := writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReport, 365*24*time.Hour)

	got, err := newestArchivedReport(archiveDir, 0, time.Now())
	require.NoError(t, err)
	assert.Equal(t, path, got)
	got, err = newestArchivedReport(archiveDir, archiveMaxAge, time.Now())
	require.NoError(t, err)
	assert.Equal(t, "", got)
}

func TestJoinProblemInstalls(t *testing.T) {
	assert.Equal(t, "", joinProblemInstalls(nil))
	assert.Equal(t, "Slack;Zoom", joinProblemInstalls([]managedInstall{{Name: "Slack"}, {Name: "Zoom"}}))
}

func TestMunkiDateUnmarshalInvalidString(t *testing.T) {
	var md MunkiDate
	err := md.UnmarshalPlist(func(v interface{}) error {
		switch target := v.(type) {
		case *time.Time:
			return errors.New("not a date")
		case *string:
			*target = "not a date"
			return nil
		default:
			return errors.New("unexpected target")
		}
	})
	assert.Error(t, err)
	assert.ErrorContains(t, err, "unable to parse date")
	assert.Empty(t, md.String())
}

// When a Munki run starts between the existence check and the open, the live report is gone
// by the time it is opened, and the archive answers as if it had been absent all along.
func TestLoadMunkiReportLiveMovedDuringRead(t *testing.T) {
	withReportPath(t)
	archived := writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReportMunki7, time.Hour)

	report, gotPath, err := loadMunkiReport(utils.MockFileSystem{FileExists: true})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, archived, gotPath)
	assert.Equal(t, "7.0.0", report.ManagedInstallVersion)
}

// A live path that cannot be checked for a reason other than not existing is an error, not a
// reason to read an archive: the symbolic link loop and the permission error say nothing about
// whether a run is in progress.
func TestLoadMunkiReportLiveStatErrorIsReturned(t *testing.T) {
	withReportPath(t)
	writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReportMunki7, time.Hour)
	require.NoError(t, os.Symlink(reportPath, reportPath))

	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	assert.Nil(t, report)
	assert.Equal(t, reportPath, gotPath)
	assert.ErrorContains(t, err, "check ManagedInstallReport file")

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	assert.Error(t, err)
	assert.Nil(t, rows)

	installs, err := MunkiInstallsGenerate(context.Background(), table.QueryContext{})
	assert.Error(t, err)
	assert.Nil(t, installs)

	report, gotPath, err = loadMunkiReport(utils.MockFileSystem{Err: os.ErrPermission})
	assert.Nil(t, report)
	assert.Equal(t, reportPath, gotPath)
	assert.ErrorIs(t, err, os.ErrPermission)
}

// A directory at the live path is a report that cannot be read, so it is an error.
func TestLoadMunkiReportLiveDirectoryIsError(t *testing.T) {
	withReportPath(t)
	writeArchivedReport(t, "ManagedInstallReport-2000-01-01-000000.plist", testManagedInstallReportMunki7, time.Hour)
	require.NoError(t, os.Mkdir(reportPath, 0755))

	_, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	assert.Equal(t, reportPath, gotPath)
	assert.ErrorContains(t, err, "decode ManagedInstallReport plist")
}

// An archive directory that exists but cannot be read is an error, not an empty archive: the
// newest report could be in it. Here a regular file stands where the directory should be, and
// the in-progress live report is not returned in its place.
func TestLoadMunkiReportArchiveDirUnreadableIsError(t *testing.T) {
	withReportPath(t)
	require.NoError(t, os.WriteFile(archiveDir, []byte("not a directory"), 0600))

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	assert.ErrorContains(t, err, "read ManagedInstallReport archive directory")
	assert.Nil(t, rows)

	require.NoError(t, os.WriteFile(reportPath, inProgressReport, 0600))
	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	assert.Nil(t, report)
	assert.Equal(t, archiveDir, gotPath)
	assert.ErrorContains(t, err, "read ManagedInstallReport archive directory")
}

// Two archives with the same modification time do not say which run finished last, so neither
// is chosen, whichever order their names sort in.
func TestNewestArchivedReportTiedModificationTimes(t *testing.T) {
	withReportPath(t)
	older := writeArchivedReport(t, "ManagedInstallReport-2026-12-19-100000.plist", testManagedInstallReport, time.Hour)
	newer := writeArchivedReport(t, "ManagedInstallReport-2026-12-19-100001.plist", testManagedInstallReportMunki7, time.Hour)
	info, err := os.Stat(older)
	require.NoError(t, err)
	require.NoError(t, os.Chtimes(newer, info.ModTime(), info.ModTime()))

	rows, err := MunkiInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Nil(t, rows)

	// A third archive modified later than both is chosen as usual.
	newest := writeArchivedReport(t, "ManagedInstallReport-2026-12-19-090000.plist", testManagedInstallReportMunki7, time.Minute)
	report, gotPath, err := loadMunkiReport(utils.OSFileSystem{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, newest, gotPath)
}
