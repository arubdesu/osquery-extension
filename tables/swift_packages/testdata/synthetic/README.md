# Synthetic fixtures

`derived-data/info.plist` is an anonymized, synthetic copy of the `info.plist` Xcode writes in each project directory in `~/Library/Developer/Xcode/DerivedData`: an XML property list with the two keys `LastAccessedDate` and `WorkspacePath`. The tests replace `HOME_PLACEHOLDER` with a temporary home. It is not a copy of any file on a real computer.
