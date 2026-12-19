# munki_info and munki_installs

Both tables read the report [Munki](https://github.com/munki/munki) writes during each `managedsoftwareupdate` run. `munki_info` returns one row that describes the run. `munki_installs` returns one row for each item in the report's `ManagedInstalls` array. Both tables are macOS only. On a Mac without Munki, they return no rows.

## Which report is read

Near the start of every run, Munki moves the previous run's `/Library/Managed Installs/ManagedInstallReport.plist` into `/Library/Managed Installs/Archives/` as `ManagedInstallReport-<yyyy-MM-dd-HHmmss>.plist`, in local time. Until the run first saves its own report, the live report does not exist. Munki then saves the live report at points during the run, for example after the update check and after the install session. It records `EndTime` only in the last save, when the run finishes. Between those saves, the live report describes a run in progress: it has the run's `StartTime` and no `EndTime`. An install-only run (`--installonly`, the logout install from the login window, or an install from Managed Software Center that needs no logout) first reads the previous report into memory, so its mid-run saves keep the previous run's `EndTime`, which is before the new `StartTime`. Munki keeps the newest 100 archived reports.

The tables choose the report in this order:

1. If the live path cannot be checked for a reason other than not existing (for example a permission error or a symbolic link loop), or the live report exists and cannot be opened or decoded (a directory at the live path included), the query fails with an error. An archived report does not replace it, so that a broken report is not hidden. Only a live path that does not exist counts as absent.
2. If the live report decodes and has an `EndTime` that is not before its `StartTime`, it is read. The run that wrote it is finished.
3. If the live report does not exist, or a run moves it after the existence check and before the file is opened, or it decodes with no `EndTime` or with an `EndTime` before its `StartTime`, the newest archived report is read. "Newest" is the most recent modification time among the regular files in `Archives/` whose names start with `ManagedInstallReport-` and end with `.plist`. The modification time is used, not the timestamp in the file name, because the move keeps the modification time of the run that wrote the report, and the name means different things in different Munki versions. Munki 7 names the file from the time of the move ([reports.swift](https://github.com/munki/munki/blob/v7.4.3/code/cli/munki/shared/reports.swift#L95)). Munki 6 names it from the report's modification time ([reports.py](https://github.com/munki/munki/blob/v6.7.1/code/client/munkilib/reports.py#L100-L103)). Both write local time with no UTC offset. Munki also sorts its archive by modification time.
4. If two or more archived reports share the newest modification time, none is used, because the modification time does not say which run finished last. If the newest archived report was modified more than 7 days ago, it is not used. Munki usually runs hourly, so on a healthy Mac the newest archive is at most a few hours old. A report older than a week means Munki has not completed a run in a week.
5. If no archived report is chosen, the in-progress live report from step 3 is read, if there is one. Its rows describe the run in progress. Its `end_time` is empty, or for an install-only run it is the previous run's end, earlier than `start_time`.
6. If there is no live report and no archived report is chosen, the tables return no rows and no error.

An archived report that is chosen and cannot be decoded makes the query fail with an error. So does an `Archives/` that exists and cannot be read (for example a permission error, or a file where the directory should be), and an entry in it that cannot be checked for a reason other than having been removed since the directory was read. In these cases the tables do not try an older archive or fall back to an in-progress live report, because the newest archived report could be the one that was not read. A missing `Archives/` has no archived reports.

## The report_path column

Both tables have a `report_path` column with the full path of the report that the row came from. The value is `/Library/Managed Installs/ManagedInstallReport.plist` for the live report, and the archived file's path when an archived report answered.

`end_time` gives the time the run that wrote the report ended. When no archived report is chosen and the tables read the live report of a run in progress, `end_time` is empty, or for an install-only run it is the previous run's end, earlier than `start_time`.

```sql
SELECT version, end_time, success, report_path FROM munki_info;
```

```sql
SELECT name, installed, installed_version, version_to_install
FROM munki_installs
WHERE report_path LIKE '%/Archives/%';
```
