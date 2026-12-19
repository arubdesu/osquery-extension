package munki

// This was originally based on https://github.com/kolide/launcher/blob/master/pkg/osquery/tables/munki/munki.go but they refactored it and I'm lazy...

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/pkg/errors"
)

// MunkiDate can unmarshal both string dates (Munki 6) and date objects (Munki 7)
type MunkiDate time.Time

// UnmarshalPlist handles plist unmarshaling for both string and date types
func (md *MunkiDate) UnmarshalPlist(unmarshal func(interface{}) error) error {
	// First try to unmarshal as time.Time (Munki 7 date format)
	var t time.Time
	if err := unmarshal(&t); err == nil {
		*md = MunkiDate(t)
		return nil
	}

	// If that fails, try to unmarshal as string (Munki 6 format)
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}

	// Parse the string into time
	t, err := time.Parse("2006-01-02 15:04:05 -0700", s)
	if err != nil {
		// Try RFC3339 format (ISO 8601) as fallback
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return fmt.Errorf("unable to parse date: %s", s)
		}
	}

	*md = MunkiDate(t)
	return nil
}

// String returns the date in Munki 6 format for consistency
func (md MunkiDate) String() string {
	t := time.Time(md)
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05 +0000")
}

// joinProblemInstalls concatenates the names of the items Munki could not
// install.
func joinProblemInstalls(items []managedInstall) string {
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.Name)
	}
	return strings.Join(names, ";")
}

type munkiReport struct {
	ConsoleUser           string
	StartTime             MunkiDate
	EndTime               MunkiDate
	Errors                []string
	Warnings              []string
	ProblemInstalls       []managedInstall
	ManagedInstallVersion string
	ManifestName          string
	ManagedInstalls       []managedInstall
}

type managedInstall struct {
	Installed        bool   `plist:"installed"`
	InstalledVersion string `plist:"installed_version"`
	VersionToInstall string `plist:"version_to_install"`
	Name             string `plist:"name"`
	DisplayName      string `plist:"display_name"`
}

func MunkiInfoColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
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
	}
}

func MunkiInfoGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	fs := utils.OSFileSystem{}
	report, path, err := loadMunkiReport(fs)
	if err != nil {
		return nil, err
	}

	if report == nil { // no files found
		return nil, nil
	}

	errors := strings.Join(report.Errors, ";")
	warnings := strings.Join(report.Warnings, ";")
	problemInstalls := joinProblemInstalls(report.ProblemInstalls)

	results := []map[string]string{
		{
			"start_time":       report.StartTime.String(),
			"end_time":         report.EndTime.String(),
			"console_user":     report.ConsoleUser,
			"version":          report.ManagedInstallVersion,
			"success":          fmt.Sprintf("%v", len(report.Errors) == 0),
			"errors":           errors,
			"warnings":         warnings,
			"problem_installs": problemInstalls,
			"manifest_name":    report.ManifestName,
			"report_path":      path,
		},
	}

	return results, nil
}

func MunkiInstallsColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("installed_version"),
		table.TextColumn("version_to_install"),
		table.TextColumn("installed"),
		table.TextColumn("name"),
		table.TextColumn("end_time"),
		table.TextColumn("display_name"),
		table.TextColumn("report_path"),
	}
}

func MunkiInstallsGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	fs := utils.OSFileSystem{}
	report, path, err := loadMunkiReport(fs)
	if err != nil {
		return nil, err
	}
	if report == nil {
		return nil, nil
	}
	var results []map[string]string

	for _, install := range report.ManagedInstalls {
		results = append(results, map[string]string{
			"installed_version":  install.InstalledVersion,
			"version_to_install": install.VersionToInstall,
			"installed":          fmt.Sprintf("%v", install.Installed),
			"name":               install.Name,
			"end_time":           report.EndTime.String(),
			"display_name":       install.DisplayName,
			"report_path":        path,
		})
	}

	return results, nil

}

// reportPath, archiveDir and archiveMaxAge are global variables to ease testing.
var reportPath = "/Library/Managed Installs/ManagedInstallReport.plist"

// archiveDir is where Munki moves the previous run's report near the start of every run. Munki
// names each file ManagedInstallReport-<yyyy-MM-dd-HHmmss>.plist in local time and keeps the
// newest 100.
var archiveDir = "/Library/Managed Installs/Archives"

// archiveMaxAge bounds how old an archived report can be and still stand in for the live one.
// Munki usually runs hourly, so on a healthy Mac the newest archive is at most hours old. An
// archive older than a week means Munki has not completed a run in a week, and its contents no
// longer describe what Munki manages.
var archiveMaxAge = 7 * 24 * time.Hour

const (
	archivedReportPrefix = "ManagedInstallReport-"
	archivedReportSuffix = ".plist"
)

// loadMunkiReport returns the decoded report and the path it was read from.
//
// Munki moves the live report into archiveDir near the start of a run. Until the run writes
// its first report, the live path does not exist. Munki then saves the report again at points
// during the run, for example after the update check and after the install session, and
// records EndTime only in the last save, when the run finishes. Between those saves, the live
// report describes a run in progress: it has the run's StartTime and no EndTime. An
// install-only run first reads the previous report into memory, so its mid-run saves keep the
// previous run's EndTime, which is before the new StartTime.
//
// A live report that decodes and has an EndTime not before its StartTime is returned. When the
// live report is absent, or decodes with no EndTime or with an EndTime before its StartTime,
// the newest archived report is read instead, if it is not older than archiveMaxAge. When
// there is no such archive, the in-progress live report is returned if there is one. Only a
// live path that does not exist counts as absent. A live path that cannot be checked, for
// example because of a permission error or a symbolic link loop, or a live report that exists
// but cannot be opened or decoded, is returned as an error, not replaced by an archive, so
// that a broken report is not hidden.
//
// A nil report with a nil error means there is no live report and no usable archive.
func loadMunkiReport(fs utils.FileSystem) (*munkiReport, string, error) {
	if fs == nil {
		fs = utils.OSFileSystem{}
	}
	var partial *munkiReport
	_, statErr := fs.Stat(reportPath)
	switch {
	case errors.Is(statErr, os.ErrNotExist):
		// No live report: a Munki run has moved it into archiveDir, or Munki is not installed.
	case statErr != nil:
		return nil, reportPath, errors.Wrap(statErr, "check ManagedInstallReport file")
	default:
		report, err := decodeMunkiReport(reportPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// The live report can be moved between the Stat and the open when a Munki run starts.
		case err != nil:
			return report, reportPath, err
		case reportInProgress(report):
			partial = report
		default:
			return report, reportPath, nil
		}
	}

	path, err := newestArchivedReport(archiveDir, archiveMaxAge, time.Now())
	if err != nil {
		return nil, archiveDir, err
	}
	if path == "" {
		if partial != nil {
			return partial, reportPath, nil
		}
		return nil, "", nil
	}
	report, err := decodeMunkiReport(path)
	return report, path, err
}

// reportInProgress reports whether report was saved by a run that has not finished. A plist
// with no EndTime key leaves the field at its zero value. An EndTime before the StartTime is
// the previous run's, copied into the report by an install-only run.
func reportInProgress(report *munkiReport) bool {
	endTime := time.Time(report.EndTime)
	startTime := time.Time(report.StartTime)
	return endTime.IsZero() || endTime.Before(startTime)
}

// newestArchivedReport returns the path of the most recently modified archived report in dir,
// or "" when there is none or the newest is older than maxAge. A maxAge of 0 or less removes
// the bound. When two or more reports share the newest modification time, none is returned,
// because the modification time does not say which run finished last. A dir that does not exist has no archived reports. Any other error reading dir,
// or checking an entry that has not been removed since dir was read, is returned, because the
// newest report could be the one that was not read.
//
// The modification time is used, not the timestamp in the file name: Munki renames the live
// report into the archive, and a rename keeps the modification time, so it dates the run that
// wrote the contents. The name means different things in different Munki versions: Munki 7
// formats the time of the move (reports.swift), and Munki 6 formats the report's modification
// time (reports.py). Both use local time with no UTC offset. Munki itself sorts the archive by
// modification time when it prunes it to 100 files.
func newestArchivedReport(dir string, maxAge time.Duration, now time.Time) (string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.Wrap(err, "read ManagedInstallReport archive directory")
	}

	var newestPath string
	var newestModified time.Time
	tied := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, archivedReportPrefix) || !strings.HasSuffix(name, archivedReportSuffix) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			// Munki prunes the oldest archives near the start of a run.
			continue
		}
		if err != nil {
			return "", errors.Wrap(err, "check archived ManagedInstallReport file")
		}
		if !info.Mode().IsRegular() {
			continue
		}
		switch {
		case info.ModTime().After(newestModified):
			newestModified = info.ModTime()
			newestPath = filepath.Join(dir, name)
			tied = false
		case newestPath != "" && info.ModTime().Equal(newestModified):
			tied = true
		}
	}
	if newestPath == "" || tied {
		return "", nil
	}
	if maxAge > 0 && now.Sub(newestModified) > maxAge {
		return "", nil
	}
	return newestPath, nil
}

func decodeMunkiReport(path string) (*munkiReport, error) {
	var report munkiReport
	file, err := os.Open(path)
	if err != nil {
		return &report, errors.Wrap(err, "open ManagedInstallReport file")
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Printf("close ManagedInstallReport file: %v", err)
		}
	}()

	if err := plist.NewDecoder(file).Decode(&report); err != nil {
		return &report, errors.Wrap(err, "decode ManagedInstallReport plist")
	}

	return &report, nil
}
