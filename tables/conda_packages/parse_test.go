package conda_packages

import (
	"fmt"
	"math/big"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// record returns a package record for openssl 3.4.0 with members replaced or added: a value of
// "" removes the member, and any other value is its raw JSON.
func record(members map[string]string) string {
	base := map[string]string{
		"name":         `"openssl"`,
		"version":      `"3.4.0"`,
		"build":        `"h39f12f2_0"`,
		"build_number": `0`,
		"channel":      `"https://conda.anaconda.org/conda-forge"`,
		"subdir":       `"osx-arm64"`,
		"url":          `"https://conda.anaconda.org/conda-forge/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`,
		"md5":          `"00112233445566778899aabbccddeeff"`,
		"sha256":       `"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"`,
		"files":        `["bin/openssl"]`,
		"paths_data":   `{"paths": [{"_path": "bin/openssl", "path_type": "hardlink"}], "paths_version": 1}`,
		"auth":         `"alice:hunter2"`,
	}
	for key, value := range members {
		base[key] = value
	}
	var parts []string
	for _, key := range []string{"auth", "build", "build_number", "channel", "files", "md5", "name",
		"paths_data", "schannel", "sha256", "subdir", "url", "version", "extra"} {
		if value := base[key]; value != "" {
			parts = append(parts, `"`+key+`": `+value)
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

const opensslFile = "openssl-3.4.0-h39f12f2_0.json"

// TestParseRecordListsAPackage: a record conda writes is listed with every column it reports, its
// files list is read only for link scripts, and its auth and paths_data are not read.
func TestParseRecordListsAPackage(t *testing.T) {
	got := parseRecord(opensslFile, []byte(record(nil)))
	want := parsedRecord{entry: condaEntry{Name: "openssl", Version: "3.4.0", Build: "h39f12f2_0",
		BuildNumber: "0", Channel: "https://conda.anaconda.org/conda-forge",
		Subdir: "osx-arm64", URLKind: kindRemote, URLHost: "conda.anaconda.org",
		MD5: "00112233445566778899aabbccddeeff", SHA256: strings.Repeat("00112233445566778899aabbccddeeff", 2),
		RecordFile: opensslFile, LinkScripts: "0"},
		urlDir: "https://conda.anaconda.org/conda-forge/osx-arm64"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// TestParseRecordOutcomes: a record conda skips or cannot read is not listed, and is counted by
// why. A record conda reads whose name, version or build this table does not report is dropped.
func TestParseRecordOutcomes(t *testing.T) {
	for name, testCase := range map[string]struct {
		file, data string
		want       recordOutcome
	}{
		"named for another version":              {"openssl-3.3.2-h39f12f2_0.json", record(nil), recordIgnored},
		"named for another build":                {"openssl-3.4.0-h0_0.json", record(nil), recordIgnored},
		"a name that is not a string":            {opensslFile, record(map[string]string{"name": `7`}), recordIgnored},
		"a null version":                         {opensslFile, record(map[string]string{"version": `null`}), recordIgnored},
		"no name":                                {opensslFile, record(map[string]string{"name": ""}), recordUnparsed},
		"no build":                               {opensslFile, record(map[string]string{"build": ""}), recordUnparsed},
		"a file name with one hyphen":            {"openssl-3.4.0.json", record(nil), recordUnparsed},
		"not JSON":                               {opensslFile, `{"name": "openssl",`, recordUnparsed},
		"an array":                               {opensslFile, `["openssl"]`, recordUnparsed},
		"invalid UTF-8":                          {opensslFile, record(map[string]string{"extra": "\"\xff\""}), recordUnparsed},
		"nested past the depth limit":            {opensslFile, record(map[string]string{"extra": strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1)}), recordUnparsed},
		"a name with a space":                    {"open ssl-3.4.0-h39f12f2_0.json", record(map[string]string{"name": `"open ssl"`}), recordDropped},
		"a version with a credential":            {"openssl-ghp_" + strings.Repeat("a", 36) + "-h39f12f2_0.json", record(map[string]string{"version": `"ghp_` + strings.Repeat("a", 36) + `"`}), recordDropped},
		"a credential only the file name spells": {"sk-proj-" + strings.Repeat("a", 24) + ".json", record(map[string]string{"name": `"sk"`, "version": `"proj"`, "build": `"` + strings.Repeat("a", 24) + `"`}), recordDropped},
		"a name longer than the cap":             {strings.Repeat("a", maxNameLen+1) + "-3.4.0-h39f12f2_0.json", record(map[string]string{"name": `"` + strings.Repeat("a", maxNameLen+1) + `"`}), recordDropped},
		"a hyphenated name is listed":            {"ca-certificates-2024.8.30-hf0a4a13_0.json", record(map[string]string{"name": `"ca-certificates"`, "version": `"2024.8.30"`, "build": `"hf0a4a13_0"`}), recordListed},
		"an escaped name equal to file":          {opensslFile, record(map[string]string{"name": `"open\u0073sl"`}), recordListed},
		"another name and no version":            {opensslFile, record(map[string]string{"name": `"other"`, "version": ""}), recordUnparsed},
		"a UTF-8 byte order mark":                {opensslFile, "\xef\xbb\xbf" + record(nil), recordListed},
		"an object subdir":                       {opensslFile, record(map[string]string{"subdir": `{"a": 1}`}), recordUnparsed},
		"an array url":                           {opensslFile, record(map[string]string{"url": `["https://x"]`}), recordUnparsed},
		"an object md5":                          {opensslFile, record(map[string]string{"md5": `{}`}), recordUnparsed},
		"a number subdir is read":                {opensslFile, record(map[string]string{"subdir": `64`}), recordListed},
		"no build number":                        {opensslFile, record(map[string]string{"build_number": ""}), recordUnparsed},
		"a null build number":                    {opensslFile, record(map[string]string{"build_number": `null`}), recordUnparsed},
		"a string build number":                  {opensslFile, record(map[string]string{"build_number": `"0"`}), recordUnparsed},
		"a fractional build number":              {opensslFile, record(map[string]string{"build_number": `1.5`}), recordUnparsed},
		"an exponent build number":               {opensslFile, record(map[string]string{"build_number": `1e2`}), recordUnparsed},
		"an object build number":                 {opensslFile, record(map[string]string{"build_number": `{}`}), recordUnparsed},
		"a boolean build number":                 {opensslFile, record(map[string]string{"build_number": `true`}), recordListed},
		"a negative build number":                {opensslFile, record(map[string]string{"build_number": `-1`}), recordListed},
		"a channel that is a number":             {opensslFile, record(map[string]string{"channel": `5`}), recordUnparsed},
		"a channel that is a boolean":            {opensslFile, record(map[string]string{"channel": `true`}), recordUnparsed},
		"a channel object with another key":      {opensslFile, record(map[string]string{"channel": `{"bad": 1}`}), recordUnparsed},
		"a channel object with self":             {opensslFile, record(map[string]string{"channel": `{"name": "x", "self": 1}`}), recordUnparsed},
		"a channel object Channel takes":         {opensslFile, record(map[string]string{"channel": `{"name": "conda-forge", "platform": null}`}), outcomeUndecided},
		"an empty channel object":                {opensslFile, record(map[string]string{"channel": `{}`}), outcomeUndecided},
		"a channel object with channels":         {opensslFile, record(map[string]string{"channel": `{"name": "x", "channels": [], "bad": 1}`}), outcomeUndecided},
		"a channel object with an escaped key":   {opensslFile, record(map[string]string{"channel": `{"n\u0061me": "x"}`}), outcomeUndecided},
		"a channel array of seven items":         {opensslFile, record(map[string]string{"channel": `[1, 2, 3, 4, 5, 6, 7]`}), recordUnparsed},
		"an empty channel array":                 {opensslFile, record(map[string]string{"channel": `[]`}), recordUnparsed},
		"a channel array of one name":            {opensslFile, record(map[string]string{"channel": `["conda-forge"]`}), recordUnparsed},
		"a schannel that is an object":           {opensslFile, record(map[string]string{"channel": "", "schannel": `{"name": "conda-forge"}`}), outcomeUndecided},
		"a schannel that is an array":            {opensslFile, record(map[string]string{"channel": "", "schannel": `["conda-forge"]`}), recordUnparsed},
		"a channel that is an array":             {opensslFile, record(map[string]string{"channel": `[1, 2, 3, 4, 5, 6, 7, 8]`}), recordUnparsed},
		"a schannel that is a number":            {opensslFile, record(map[string]string{"channel": "", "schannel": `5`}), recordUnparsed},
		"a number schannel under a channel":      {opensslFile, record(map[string]string{"schannel": `5`}), recordListed},
		"a NaN subdir":                           {opensslFile, record(map[string]string{"subdir": `NaN`}), recordUnsupported},
		"Infinity in a key not read":             {opensslFile, record(map[string]string{"extra": `[Infinity, 1]`}), recordUnsupported},
		"a -Infinity build number":               {opensslFile, record(map[string]string{"build_number": `-Infinity`}), recordUnsupported},
		"NaN inside a string is JSON":            {opensslFile, record(map[string]string{"extra": `"NaN Infinity"`}), recordListed},
		"-NaN, which json.loads refuses":         {opensslFile, record(map[string]string{"subdir": `-NaN`}), recordUnparsed},
		"+Infinity, which json.loads refuses":    {opensslFile, record(map[string]string{"subdir": `+Infinity`}), recordUnparsed},
		"nan in lowercase":                       {opensslFile, record(map[string]string{"subdir": `nan`}), recordUnparsed},
		"NaN with more invalid JSON":             {opensslFile, `{"name": NaN,`, recordUnparsed},
		"--Infinity, which json.loads refuses":   {opensslFile, record(map[string]string{"subdir": `--Infinity`}), recordUnparsed},
		"a number followed by NaN":               {opensslFile, record(map[string]string{"subdir": `1NaN`}), recordUnparsed},
		"Infinity as an exponent":                {opensslFile, record(map[string]string{"subdir": `1eInfinity`}), recordUnparsed},
		"NaN followed by a fraction":             {opensslFile, record(map[string]string{"subdir": `NaN.5`}), recordUnparsed},
		"Infinity followed by a letter":          {opensslFile, record(map[string]string{"subdir": `Infinityx`}), recordUnparsed},
		"a minus sign apart from Infinity":       {opensslFile, record(map[string]string{"subdir": `- Infinity`}), recordUnparsed},
		"NaN in an array with no spaces":         {opensslFile, record(map[string]string{"extra": `[NaN,-Infinity]`}), recordUnsupported},
		"an integer of 4,300 digits":             {opensslFile, record(map[string]string{"extra": strings.Repeat("1", 4300)}), recordListed},
		"an integer of 4,301 digits":             {opensslFile, record(map[string]string{"extra": strings.Repeat("1", 4301)}), recordUnparsed},
		"a negative integer of 4,300 digits":     {opensslFile, record(map[string]string{"extra": "-" + strings.Repeat("1", 4300)}), recordListed},
		"a negative integer of 4,301 digits":     {opensslFile, record(map[string]string{"extra": "-" + strings.Repeat("1", 4301)}), recordUnparsed},
		"a long integer in a nested array":       {opensslFile, record(map[string]string{"paths_data": `{"paths": [[` + strings.Repeat("9", 5000) + `]]}`}), recordUnparsed},
		"a long integer with NaN beside it":      {opensslFile, record(map[string]string{"extra": `[NaN, ` + strings.Repeat("1", 4301) + `]`}), recordUnparsed},
		"a long number with a fraction is float": {opensslFile, record(map[string]string{"extra": strings.Repeat("1", 4301) + ".5"}), recordListed},
		"a long number with an exponent":         {opensslFile, record(map[string]string{"extra": strings.Repeat("1", 4301) + "E+2"}), recordListed},
		"long digits inside a string":            {opensslFile, record(map[string]string{"extra": `"` + strings.Repeat("1", 4301) + `"`}), recordListed},
	} {
		if got := parseRecord(testCase.file, []byte(testCase.data)); outcomeOf(got) != testCase.want {
			t.Errorf("%s: outcome %d, want %d (%+v)", name, outcomeOf(got), testCase.want, got)
		}
	}
}

// outcomeUndecided stands in the tests for a record parseRecord lists undecided.
const outcomeUndecided recordOutcome = 100

// outcomeOf is parsed's outcome, or outcomeUndecided for a listed record left undecided.
func outcomeOf(parsed parsedRecord) recordOutcome {
	if parsed.outcome == recordListed && parsed.undecided {
		return outcomeUndecided
	}
	return parsed.outcome
}

// TestParseRecordDropsValues: a value outside its grammar, or one that could contain a credential,
// is not reported and is counted, and the package is still listed. A repeated key keeps its last
// value, as json.loads does.
func TestParseRecordDropsValues(t *testing.T) {
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"subdir": ""}))); !got.subdirMissing ||
		got.entry.Subdir != "" || got.droppedValues != 0 {
		t.Errorf("no subdir: %+v, want it counted as missing", got)
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"subdir": "null"}))); !got.subdirMissing {
		t.Errorf("a null subdir: %+v, want it counted as missing", got)
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"subdir": "64"}))); got.entry.Subdir != "64" ||
		got.droppedValues != 0 {
		t.Errorf("an integer subdir: %+v, want it read as str() of it, \"64\"", got)
	}
	for _, raw := range []string{"64.0", "true", "-1"} {
		if got := parseRecord(opensslFile, []byte(record(map[string]string{"subdir": raw}))); got.outcome != recordListed ||
			got.entry.Subdir != "" || got.droppedValues != 1 {
			t.Errorf("subdir %s: %+v, want listed with the subdir dropped", raw, got)
		}
	}
	for name, testCase := range map[string]struct {
		members map[string]string
		channel string
		missing bool
		outcome recordOutcome
	}{
		"schannel when channel is absent": {map[string]string{"channel": "", "schannel": `"conda-forge"`}, "conda-forge", false, recordListed},
		"channel over schannel":           {map[string]string{"schannel": `"pkgs/main"`}, "https://conda.anaconda.org/conda-forge", false, recordListed},
		"a null channel with a url":       {map[string]string{"channel": "null"}, "", true, recordListed},
		"no channel with a url":           {map[string]string{"channel": ""}, "", true, recordListed},
		"a null channel and schannel":     {map[string]string{"channel": "null", "schannel": `"pkgs/main"`}, "", true, recordListed},
		"no channel and no url":           {map[string]string{"channel": "", "url": ""}, "", false, recordListed},
		"no channel and a null url":       {map[string]string{"channel": "", "url": "null"}, "", false, recordListed},
		"a channel conda reads as None":   {map[string]string{"channel": `"None"`}, "", false, recordListed},
		"no channel and a null schannel":  {map[string]string{"channel": "", "schannel": "null"}, "", false, recordUnparsed},
	} {
		got := parseRecord(opensslFile, []byte(record(testCase.members)))
		if got.outcome != testCase.outcome || got.entry.Channel != testCase.channel ||
			got.channelMissing != testCase.missing || (got.outcome == recordListed && got.droppedValues != 0) {
			t.Errorf("%s: %+v, want outcome %d, channel %q, derived %v", name, got, testCase.outcome,
				testCase.channel, testCase.missing)
		}
	}
	for name, testCase := range map[string]struct {
		members map[string]string
		check   func(condaEntry) bool
		dropped int
	}{
		"a channel token": {map[string]string{"channel": `"https://conda.corp.example.com/t/tk-0123-4567/corp/osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a token after a host named t": {map[string]string{"channel": `"https://t/tk-0123-4567/corp"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a token after a host named T, which conda lowercases": {map[string]string{"channel": `"https://T/ak-secret-1234/conda-forge"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a host named T without a path": {map[string]string{"channel": `"https://T"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a name a token could follow": {map[string]string{"channel": `"corp/t"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"an uppercase T is no token": {map[string]string{"channel": `"https://conda.example.com/T/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.example.com/T/chan" }, 0},
		"a channel with user information": {map[string]string{"channel": `"https://alice:pw@conda.corp.example.com/corp"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel with a query": {map[string]string{"channel": `"https://conda.corp.example.com/corp?token=x"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name": {map[string]string{"channel": `"pkgs/main"`},
			func(entry condaEntry) bool { return entry.Channel == "pkgs/main" }, 0},
		"rattler's channel with a trailing slash": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/"`},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.anaconda.org/conda-forge/" }, 0},
		"conda's unknown channel": {map[string]string{"channel": `"<unknown>"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 0},
		"a local channel": {map[string]string{"channel": `"file:///Users/alice/conda-bld/osx-arm64"`,
			"url": `"file:///Users/alice/conda-bld/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`},
			func(entry condaEntry) bool {
				return entry.Channel == "" && entry.URLKind == kindLocal && entry.URLHost == ""
			}, 0},
		"a host named t without a path": {map[string]string{"channel": `"https://t"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a host named t with a trailing slash": {map[string]string{"channel": `"https://t/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a URL of the scheme c": {map[string]string{"channel": `"c://evil.example.com/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a local absolute path": {map[string]string{"channel": `"/Users/alice/conda-bld"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 0},
		"a local Windows drive path": {map[string]string{"channel": `"C:/Users/alice/conda-bld"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 0},
		"a drive-relative file URL channel": {map[string]string{"channel": `"file:///C:conda-bld"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a local file URL channel with a drive": {map[string]string{"channel": `"file:///C:/conda-bld"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 0},
		"an empty file URL channel": {map[string]string{"channel": `"file://"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a file URL channel with a host": {map[string]string{"channel": `"file://fileserver.corp/share/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a file URL channel naming localhost": {map[string]string{"channel": `"file://localhost/srv/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a 4-slash file URL channel": {map[string]string{"channel": `"file:////fileserver.corp/share/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a file URL channel with backslashes": {map[string]string{"channel": `"file:///\\\\fileserver.corp\\share\\chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a repodata file in a URL": {map[string]string{"channel": `"https://example.com/mychan/repodata.json"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a repodata extension in the host": {map[string]string{"channel": `"https://foo.json/linux-64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a msgpack repodata extension in the host": {map[string]string{"channel": `"https://foo.MSGPACK.ZST/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a dot in a URL path segment": {map[string]string{"channel": `"https://example.com/v1.2/chan"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name with a trailing slash": {map[string]string{"channel": `"conda-forge/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name with an empty segment": {map[string]string{"channel": `"corp//main"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel URL ending in the record's subdir, as conda writes it": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.anaconda.org/conda-forge" }, 0},
		"a channel name ending in the record's subdir": {map[string]string{"channel": `"pkgs/main/osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "pkgs/main" }, 0},
		"a channel URL ending in another subdir than the record's": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/linux-64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel ending in a subdir when the record states none": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/osx-arm64"`, "subdir": "null"},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"the record's subdir that is not the last segment": {map[string]string{"channel": `"conda-forge/osx-arm64/main"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"the record's subdir followed by a slash": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/osx-arm64/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"the record's subdir after another subdir": {map[string]string{"channel": `"conda-forge/linux-64/osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel that is only the record's subdir": {map[string]string{"channel": `"osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel ending in a subdir conda does not know, which is part of the channel": {map[string]string{"channel": `"https://repo.anaconda.com/pkgs/main"`, "subdir": `"main"`},
			func(entry condaEntry) bool { return entry.Channel == "https://repo.anaconda.com/pkgs/main" }, 0},
		"a channel ending in an integer subdir conda does not know": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/64"`, "subdir": "64"},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.anaconda.org/conda-forge/64" }, 0},
		"a token segment equal to the record's subdir": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/t"`, "subdir": `"t"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a subdir-like segment equal to a subdir conda does not know": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge/linux-foo"`, "subdir": `"linux-foo"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"an empty segment before the record's subdir": {map[string]string{"channel": `"https://conda.anaconda.org/conda-forge//osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"an empty path before the record's subdir": {map[string]string{"channel": `"https://conda.anaconda.org//osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name with an empty segment before the record's subdir": {map[string]string{"channel": `"conda-forge//osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel URL with an empty segment inside": {map[string]string{"channel": `"https://conda.anaconda.org/corp//main/osx-arm64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a local channel with a query": {map[string]string{"channel": `"file:///?ref=x"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name ending in a subdir": {map[string]string{"channel": `"conda-forge/linux-64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel name with noarch inside": {map[string]string{"channel": `"corp/noarch/main"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a subdir conda does not know, in uppercase": {map[string]string{"channel": `"corp/LINUX-riscv32"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a segment that only starts like an os": {map[string]string{"channel": `"corp/linuxtools"`},
			func(entry condaEntry) bool { return entry.Channel == "corp/linuxtools" }, 0},
		"a channel URL with a port": {map[string]string{"channel": `"https://conda.corp.example.com:8443/corp/main"`},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.corp.example.com:8443/corp/main" }, 0},
		"a package file URL with a trailing slash": {map[string]string{"channel": `"https://example.com/pkg-1.0-0.conda/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a package file URL with a subdir after it": {map[string]string{"channel": `"https://example.com/pkg-1.0-0.conda/linux-64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a package extension in the host with a subdir": {map[string]string{"channel": `"https://foo.conda/linux-64"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a package extension in the host with a trailing slash": {map[string]string{"channel": `"https://foo.TAR.BZ2/"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a 4-slash file URL, a UNC share to conda": {map[string]string{"url": `"file:////fileserver.corp/share/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with a percent-encoded slash": {map[string]string{"url": `"file:///%2Ffileserver.corp/share/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with a percent-encoded backslash": {map[string]string{"url": `"file:///%5c%5cfileserver.corp/share/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with backslashes": {map[string]string{"url": `"file:///\\\\fileserver.corp\\share\\x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with a double slash inside": {map[string]string{"url": `"file:///tmp//x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with no path": {map[string]string{"url": `"file:///"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a local file url with a drive letter": {map[string]string{"url": `"file:///C:/pkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == kindLocal && entry.URLHost == "" }, 0},
		"a drive-relative file url": {map[string]string{"url": `"file:///C:pkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a drive-relative file url with a bar": {map[string]string{"url": `"file:///C|pkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file url with a percent-encoded drive colon": {map[string]string{"url": `"file:///C%3Apkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file url with a percent-encoded drive bar": {map[string]string{"url": `"file:///C%7c/pkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file url with only a drive": {map[string]string{"url": `"file:///C:"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with a short IPv4 form": {map[string]string{"url": `"https://127.1/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with a hexadecimal IPv4 label": {map[string]string{"url": `"https://0x7f.0.0.1/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with a leading zero IPv4 label": {map[string]string{"url": `"https://1.2.3.04/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with a canonical IPv4 address": {map[string]string{"url": `"https://10.0.0.1:8443/x.conda"`},
			func(entry condaEntry) bool { return entry.URLHost == "10.0.0.1:8443" }, 0},
		"a url with a numeric label inside a name": {map[string]string{"url": `"https://pkg.1.example.com/x.conda"`},
			func(entry condaEntry) bool { return entry.URLHost == "pkg.1.example.com" }, 0},
		"a url with a token reports its host": {map[string]string{"url": `"https://conda.corp.example.com/t/tk-0123-4567/corp/osx-arm64/x.conda"`},
			func(entry condaEntry) bool {
				return entry.URLKind == kindRemote && entry.URLHost == "conda.corp.example.com"
			}, 0},
		"a url with a port": {map[string]string{"url": `"https://conda.corp.example.com:8443/corp/x.conda"`},
			func(entry condaEntry) bool { return entry.URLHost == "conda.corp.example.com:8443" }, 0},
		"a url with a leading zero port": {map[string]string{"url": `"https://conda.corp.example.com:08443/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with port zero": {map[string]string{"url": `"https://conda.corp.example.com:0/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a channel with a leading zero port": {map[string]string{"channel": `"https://conda.anaconda.org:0443/conda-forge"`},
			func(entry condaEntry) bool { return entry.Channel == "" }, 1},
		"a channel with a port": {map[string]string{"channel": `"https://conda.anaconda.org:8443/conda-forge"`},
			func(entry condaEntry) bool { return entry.Channel == "https://conda.anaconda.org:8443/conda-forge" }, 0},
		"a url with an IDNA label": {map[string]string{"url": `"https://xn--80ak6aa92e.com/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a url with no scheme this table knows": {map[string]string{"url": `"gopher://conda.example.com/x"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL with a host, a UNC share to conda": {map[string]string{"url": `"file://fileserver.corp/share/pkgs/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file URL naming localhost": {map[string]string{"url": `"file://localhost/tmp/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an opaque file URL": {map[string]string{"url": `"file:relative/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an uppercase file scheme": {map[string]string{"url": `"FILE:///tmp/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an uppercase https scheme": {map[string]string{"url": `"HTTPS://repo.anaconda.com/pkgs/main/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an ftp url": {map[string]string{"url": `"ftp://mirror.example.com/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an s3 url": {map[string]string{"url": `"s3://bucket/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an http url": {map[string]string{"url": `"http://conda.corp.example.com/x.conda"`},
			func(entry condaEntry) bool {
				return entry.URLKind == kindRemote && entry.URLHost == "conda.corp.example.com"
			}, 0},
		"a local file url": {map[string]string{"url": `"file:///tmp/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == kindLocal && entry.URLHost == "" }, 0},
		"a file url whose only path is a query": {map[string]string{"url": `"file:///?ref=x"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file url with a query": {map[string]string{"url": `"file:///tmp/x.conda?ref=https://example.org"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"a file url with a fragment": {map[string]string{"url": `"file:///tmp/x.conda#x"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an uppercase md5": {map[string]string{"md5": `"00112233445566778899AABBCCDDEEFF"`},
			func(entry condaEntry) bool { return entry.MD5 == "" }, 1},
		"a short sha256": {map[string]string{"sha256": `"0011"`},
			func(entry condaEntry) bool { return entry.SHA256 == "" }, 1},
		"null digests": {map[string]string{"md5": `null`, "sha256": `null`},
			func(entry condaEntry) bool { return entry.MD5 == "" && entry.SHA256 == "" }, 0},
		"empty digests": {map[string]string{"md5": `""`, "sha256": `""`},
			func(entry condaEntry) bool { return entry.MD5 == "" && entry.SHA256 == "" }, 0},
		"a boolean build number": {map[string]string{"build_number": `false`},
			func(entry condaEntry) bool { return entry.BuildNumber == "" }, 1},
		"a negative build number": {map[string]string{"build_number": `-3`},
			func(entry condaEntry) bool { return entry.BuildNumber == "" }, 1},
		"a negative zero build number": {map[string]string{"build_number": `-0`},
			func(entry condaEntry) bool { return entry.BuildNumber == "0" }, 0},
		"a build number longer than the column holds": {map[string]string{"build_number": `1234567890123456789012`},
			func(entry condaEntry) bool { return entry.BuildNumber == "" }, 1},
		"a subdir with a credential": {map[string]string{"subdir": `"xoxb-1234567890"`},
			func(entry condaEntry) bool { return entry.Subdir == "" }, 1},
		"a host name longer than DNS allows": {map[string]string{"url": `"https://` + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 63) + `/x.conda"`},
			func(entry condaEntry) bool { return entry.URLKind == "" && entry.URLHost == "" }, 1},
		"an unknown subdir form": {map[string]string{"subdir": `"OSX ARM"`},
			func(entry condaEntry) bool { return entry.Subdir == "" }, 1},
		"a repeated key keeps the last": {map[string]string{"extra": `"x", "subdir": "noarch"`},
			func(entry condaEntry) bool { return entry.Subdir == "noarch" }, 0},
	} {
		got := parseRecord(opensslFile, []byte(record(testCase.members)))
		if got.outcome != recordListed || !testCase.check(got.entry) || got.droppedValues != testCase.dropped {
			t.Errorf("%s: %+v, want listed with %d dropped", name, got, testCase.dropped)
		}
	}
}

// TestParseHistory: each package's last `+` line names the tool its revision establishes, a later
// `-` line removes it, and an undetermined revision leaves it empty.
func TestParseHistory(t *testing.T) {
	history := strings.Join([]string{
		"+python-2.7.18-0",
		"==> 2016-01-01 00:00:00 <==",
		"# cmd: /opt/anaconda/bin/conda install numpy",
		"+numpy-1.10.4-py27_0",
		"==> 2026-11-02 09:14:31 <==",
		"# cmd: /Users/alice/miniforge3/bin/conda install openssl",
		"# conda version: 26.9.1",
		"+conda-forge/osx-arm64::openssl-3.3.2-h8359307_0",
		"+conda-forge/osx-arm64::zlib-1.3.1-h8359307_2",
		"+conda-forge/osx-arm64::xz-5.6.3-h39f12f2_0",
		"==> 2026-12-01 16:40:02 <==",
		"# cmd: micromamba install -n base openssl",
		"# conda version: 3.8.0",
		"-conda-forge/osx-arm64::openssl-3.3.2-h8359307_0",
		"+https://conda.anaconda.org/conda-forge/osx-arm64::openssl-3.4.0-h39f12f2_0",
		"==> 2026-12-02 08:00:00 <==",
		"# cmd: /Users/alice/conda tools/bin/mamba install tk",
		"# conda version: 26.11.0",
		"+conda-forge/osx-arm64::tk-8.6.13-h5083fa2_1",
		"==> 2026-12-03 08:00:00 <==",
		"# cmd: C:\\Users\\alice\\miniconda3\\Scripts\\conda-script.py install libzlib",
		"  # conda version: 25.1.1  ",
		"+conda-forge/win-64::libzlib-1.3.1-h2466b09_2",
		"==> 2026-12-04 08:00:00 <==",
		"# cmd: /Users/alice/miniforge3/lib/python3.12/site-packages/conda/__main__.py install pcre2",
		"# conda version: 26.11.0",
		"+conda-forge/osx-arm64::pcre2-10.44-h297a79d_2",
		"-conda-forge/osx-arm64::xz-5.6.3-h39f12f2_0",
		"",
	}, "\r\n")
	got := parseHistory([]byte(history))
	// zlib's conda revision is followed by micromamba's, and openssl's micromamba revision by one
	// whose tool is not established, so each may have been relinked since. libzlib's and pcre2's
	// revisions were written by conda's History class, which records a difference against the
	// prefix rather than its own transaction, so they are withheld too.
	want := map[string]string{
		"numpy-1.10.4-py27_0":      "",
		"zlib-1.3.1-h8359307_2":    "",
		"openssl-3.4.0-h39f12f2_0": "",
		"tk-8.6.13-h5083fa2_1":     "",
		"libzlib-1.3.1-h2466b09_2": "",
		"pcre2-10.44-h297a79d_2":   "",
	}
	relinked := map[string]bool{"zlib-1.3.1-h8359307_2": true, "openssl-3.4.0-h39f12f2_0": true,
		"libzlib-1.3.1-h2466b09_2": true, "pcre2-10.44-h297a79d_2": true}
	if got.revisions != 6 || !reflect.DeepEqual(got.linkedBy, want) || len(got.versionUnknown) != 0 ||
		!reflect.DeepEqual(got.relinkUnconfirmed, relinked) {
		t.Errorf("got %d revisions, %v and %v, want 6, %v and %v", got.revisions, got.linkedBy,
			got.relinkUnconfirmed, want, relinked)
	}
	odd := parseHistory([]byte("==> 2026-12-01 16:40:02 <==\n# cmd: /opt/bin/conda install openssl\n" +
		"# conda version: 1!!2\n+openssl-3.4.0-0\n==> 2026-12-02 16:40:02 <==\n" +
		"# cmd: /opt/bin/conda install zlib\n+zlib-1.3.1-0\n"))
	if odd.linkedBy["openssl-3.4.0-0"] != "" || !odd.versionUnknown["openssl-3.4.0-0"] ||
		odd.linkedBy["zlib-1.3.1-0"] != "" || odd.versionUnknown["zlib-1.3.1-0"] {
		t.Errorf("a version conda does not write: %+v, want openssl withheld and counted, zlib only empty", odd)
	}
	if got := parseHistory([]byte("// not relevant for pixi but for `conda run -p`")); got.revisions != 0 ||
		len(got.linkedBy) != 0 {
		t.Errorf("pixi's history: %+v, want no revision", got)
	}
}

// TestALaterRevisionOfAnotherToolWithholdsTheTool: conda's history writes no line for a package
// a revision relinks without changing its dist, such as `--force-reinstall`, so a package last
// linked by one tool keeps it only while every later revision is that tool's, and a later `+`
// line attributes it again.
func TestALaterRevisionOfAnotherToolWithholdsTheTool(t *testing.T) {
	head := func(cmd, version string) string {
		return "==> 2026-12-01 10:00:00 <==\n# cmd: " + cmd + "\n# conda version: " + version + "\n"
	}
	for name, testCase := range map[string]struct {
		history  string
		want     string
		relinked bool
	}{
		"a later conda revision after micromamba's": {head("/bin/micromamba create -p env demo", "3.8.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" + head("/bin/conda install --force-reinstall demo", "26.11.0"),
			"", true},
		"a later mamba 1 revision after micromamba's": {head("/bin/micromamba create -p env demo", "3.8.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" +
			head("/opt/mambaforge/bin/mamba install --force-reinstall demo", "24.9.2"), "", true},
		"a later revision with no tool": {head("/bin/conda install demo", "26.11.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" + head("/bin/conda-env update", "26.11.0"), "", true},
		"later revisions of the same tool": {condaCreated + head("/bin/micromamba install demo", "3.8.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" + head("/bin/micromamba install zlib", "3.8.0") +
			"+conda-forge/osx-arm64::zlib-1.3.1-0\n" + head("/opt/conda/bin/micromamba update --all", "3.8.0"),
			linkedByMamba, false},
		"a later line is a second line": {head("/bin/conda install demo", "26.11.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" + head("/bin/mamba install demo", "3.8.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n", "", true},
		"a reinstall's two lines in one revision": {head("/bin/conda install demo", "26.11.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n" + head("/bin/mamba install --force-reinstall demo", "3.8.0") +
			"-conda-forge/osx-arm64::demo-1.0-0\n+conda-forge/osx-arm64::demo-1.0-0\n", "", false},
		"no later revision": {head("/bin/micromamba create -p env demo", "3.8.0") +
			"+conda-forge/osx-arm64::demo-1.0-0\n", linkedByMamba, false},
	} {
		got := parseHistory([]byte(testCase.history))
		if got.linkedBy["demo-1.0-0"] != testCase.want || got.relinkUnconfirmed["demo-1.0-0"] != testCase.relinked {
			t.Errorf("%s: linked by %q, relink unconfirmed %v, want %q and %v", name,
				got.linkedBy["demo-1.0-0"], got.relinkUnconfirmed["demo-1.0-0"], testCase.want, testCase.relinked)
		}
	}
}

// TestParseHistoryReadsLinesAsCondaDoes: a line before the first header is dropped, lines end
// where str.splitlines ends them, Python's whitespace is stripped, a dist of a whole-state
// revision names no tool and replaces the dists before it, and a history that is not UTF-8 is
// undecided.
func TestParseHistoryReadsLinesAsCondaDoes(t *testing.T) {
	history := "+openssl-3.4.0-h0\n# cmd: /opt/bin/mamba install openssl\n" +
		"==> 2026-01-01 00:00:00 <==\n# cmd: /opt/bin/conda install zlib\n# conda version: 26.11.0\n" +
		"+zlib-1.0-h0\v+xz-5.6.3-h0\n\x1c+tk-8.6.13-h0\x1f\n" +
		"==> 2015-01-01 00:00:00 <==\n# cmd: /opt/bin/conda install bzip2\n# conda version: 4.0.0\n" +
		"bzip2-1.0.6-0\n"
	got := parseHistory([]byte(history))
	// The second revision's whole state replaces the first's dists, so only bzip2 is in it.
	want := map[string]string{"bzip2-1.0.6-0": ""}
	if got.undecided || got.revisions != 2 || !reflect.DeepEqual(got.linkedBy, want) {
		t.Errorf("got %+v, want 2 revisions and %v", got, want)
	}
	if got := parseHistory([]byte("==> 2026-01-01 00:00:00 <==\n# cmd: conda install x\n" +
		"# conda version: 26.11.0\n+x-1-0\xff\n")); !got.undecided || len(got.linkedBy) != 0 {
		t.Errorf("not UTF-8: %+v, want undecided", got)
	}
	// conda splits `# cmd:` on any whitespace str.split takes, so a command with a non-ASCII byte
	// or whitespace other than a space or a tab leaves the history undecided.
	for _, cmd := range []string{"/opt/conda/bin/conda\u00a0/tmp/mamba install x",
		"/my\u00a0dir/conda install x", "/opt/conda/bin/conda\x1f/tmp/mamba install x",
		"/opt/caf\u00e9/bin/conda install x"} {
		line, err := strconv.Unquote(`"` + cmd + `"`)
		if err != nil {
			t.Fatal(err)
		}
		got := parseHistory([]byte("==> 2026-01-01 00:00:00 <==\n# cmd: " + line +
			"\n# conda version: 26.11.0\n+x-1-0\n"))
		if !got.undecided || got.linkedBy["x-1-0"] != "" {
			t.Errorf("%q: %+v, want undecided", line, got)
		}
	}
}

// TestParseHistoryBoundsWhatItKeeps: a history with more revisions, or more distinct dists, than
// maxHistoryEntries is undecided, so what it keeps does not grow with the number of short lines
// the read cap admits.
func TestParseHistoryBoundsWhatItKeeps(t *testing.T) {
	var dists, headers strings.Builder
	dists.WriteString("==> 2026-01-01 00:00:00 <==\n# cmd: conda install x\n# conda version: 26.11.0\n")
	for index := range maxHistoryEntries + 1 {
		dists.WriteString("+x" + strconv.Itoa(index) + "-1-0\n")
		headers.WriteString("==> 2026-01-01 00:00:00 <==\n")
	}
	for name, history := range map[string]string{"dists": dists.String(), "revisions": headers.String()} {
		if got := parseHistory([]byte(history)); !got.undecided || len(got.linkedBy) != 0 {
			t.Errorf("%s: undecided %v with %d dists kept, want undecided and none kept", name,
				got.undecided, len(got.linkedBy))
		}
	}
	within := condaCreated + "==> 2026-01-01 00:00:00 <==\n# cmd: micromamba install x\n# conda version: 3.8.0\n+x-1-0\n"
	if got := parseHistory([]byte(within)); got.undecided || got.linkedBy["x-1-0"] != linkedByMamba {
		t.Errorf("within the bound: %+v, want x linked by mamba", got)
	}
}

// TestRevisionToolIsLinear: a command of many short arguments costs time in proportion to its
// length, not its square.
func TestRevisionToolIsLinear(t *testing.T) {
	cmd := "/opt/miniconda3/bin/conda install" + strings.Repeat(" zlib", 1<<18)
	done := make(chan string, 1)
	go func() { done <- revisionTool(cmd, "26.11.0") }()
	select {
	case got := <-done:
		if got != linkedByConda {
			t.Errorf("revisionTool = %q, want conda", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("revisionTool did not finish a 1.25 MiB command within 20 seconds")
	}
}

// TestHistoryOfOnlyEmptyLinesAllocatesLittle: a history of empty lines costs no allocation per
// line, only the copy of the text.
func TestHistoryOfOnlyEmptyLinesAllocatesLittle(t *testing.T) {
	history := []byte(strings.Repeat("\n", 1<<20))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	parseHistory(history)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4<<20 {
		t.Errorf("parseHistory of 1 MiB of empty lines allocated %d bytes, want at most 4 MiB", allocated)
	}
}

// TestRevisionTool: a command naming one tool's family establishes it, and one naming both or
// neither does not.
func TestRevisionTool(t *testing.T) {
	for _, testCase := range []struct{ cmd, version, want string }{
		{"/opt/miniconda3/bin/conda update conda", "26.11.0", linkedByConda},
		{"mamba install -c conda-forge numpy", "1.5.9", linkedByMamba},
		{"/opt/miniconda3/bin/conda install -p /tmp/mamba numpy", "26.11.0", ""},
		{"anything at all", "3.8.0", linkedByMamba},
		{"conda install numpy", "", ""},
		{"conda install numpy", "not a version", ""},
		{"C:\\Miniconda3\\Scripts\\conda.exe install numpy", "4.14.0", linkedByConda},
		{"/Users/alice/miniconda3/bin/conda-env create -n mamba -f environment.yml", "26.11.0", ""},
		{"/Users/alice/miniconda3/bin/python /Users/alice/setup.py install mamba", "26.11.0", ""},
		{"/opt/miniconda3/bin/conda create -n mamba python", "26.11.0", linkedByConda},
		{"mamba install -n conda numpy", "1.5.9", linkedByMamba},
		{"/opt/miniconda3/lib/python3.12/site-packages/conda/__main__.py install numpy", "26.11.0", linkedByConda},
		{"/__main__.py install numpy", "26.11.0", ""},
		{"conda/__main__.py install numpy", "26.11.0", linkedByConda},
		{`C:\Miniconda3\Lib\site-packages\conda\__main__.py install numpy`, "26.11.0", linkedByConda},
		{"/opt/x/__main__.py install numpy", "26.11.0", ""},
		{"/opt/miniconda3/bin/conda install openssl", "4.8.0rc0", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "24.1.0.dev45+g1a2b3c4", ""},
		{"/opt/miniconda3/bin/conda install openssl", "0+unknown", ""},
		{"/opt/miniconda3/bin/conda install openssl", "1!!2", ""},
		{"/opt/miniconda3/bin/conda install openssl", "1!2.0", ""},
		{"/opt/miniconda3/bin/conda install openssl", "4.6.0a1", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "4.6.0b2", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "24.1.dev45", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "4.3.post12", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "0.0.0", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "26.11.0+dirty", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "24.1.2+gf", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "26.11.0rc1+dirty", linkedByConda},
		{"/opt/miniconda3/bin/conda install openssl", "24.1.2+gf.123", ""},
		{"/opt/miniconda3/bin/conda install openssl", "24.1+dirty", ""},
		{"/opt/miniconda3/bin/conda install openssl", "26.11.0+", ""},
		{"/opt/miniconda3/bin/conda install openssl", "26.11.0+dir-ty", ""},
	} {
		if got := revisionTool(testCase.cmd, testCase.version); got != testCase.want {
			t.Errorf("revisionTool(%q, %q) = %q, want %q", testCase.cmd, testCase.version, got,
				testCase.want)
		}
	}
}

// TestParseEnvironmentsList: each line is a prefix with its surrounding whitespace removed, and
// empty and commented lines are skipped. A line conda and micromamba read as different prefixes,
// one with a lone carriage return inside it, which only conda ends a line at, or one ending in
// white space only conda removes, U+001C to U+001F or U+00A0, is returned undecided with every
// prefix either tool reads from it.
func TestParseEnvironmentsList(t *testing.T) {
	got, undecided := parseEnvironmentsList([]byte("/Users/alice/miniforge3\r\n\n  # a comment\n /Users/alice/envs/a b \n"))
	want := []string{"/Users/alice/miniforge3", "/Users/alice/envs/a b"}
	if !reflect.DeepEqual(got, want) || undecided != nil {
		t.Errorf("got %q, undecided %q, want %q and none undecided", got, undecided, want)
	}
	got, undecided = parseEnvironmentsList([]byte("/Users/alice/envs/a\r/Users/alice/envs/b\v\n" +
		"\x1c/Users/alice/envs/c\x1f\n/Users/alice/work/demo\u00a0\n#x\u00a0\n\u00a0#x\n/Users/alice/envs/d\r\r\n"))
	wantUndecided := [][]string{{"/Users/alice/envs/a", "/Users/alice/envs/b", "/Users/alice/envs/a\r/Users/alice/envs/b"},
		{"/Users/alice/envs/c", "\x1c/Users/alice/envs/c\x1f"},
		{"/Users/alice/work/demo", "/Users/alice/work/demo\u00a0"}, {"\u00a0#x"}}
	if !reflect.DeepEqual(got, []string{"/Users/alice/envs/d"}) || !reflect.DeepEqual(undecided, wantUndecided) {
		t.Errorf("got %q, undecided %q, want only envs/d and undecided %q", got, undecided, wantUndecided)
	}
	// A line that is not UTF-8, which conda decodes with the locale's encoding and strict errors,
	// is undecided with micromamba's prefix, or with none when micromamba skips it.
	got, undecided = parseEnvironmentsList([]byte("/home/alice/env_\xff_dir\n# \xff\n/home/alice/envs/e\n"))
	wantUndecided = [][]string{{"/home/alice/env_\xff_dir"}, nil}
	if !reflect.DeepEqual(got, []string{"/home/alice/envs/e"}) || !reflect.DeepEqual(undecided, wantUndecided) {
		t.Errorf("got %q, undecided %q, want only envs/e and undecided %q", got, undecided, wantUndecided)
	}
	// libmamba's read_lines skips a line starting with `@` other than `@EXPLICIT`, which conda
	// reads as a prefix, so such a line is undecided with conda's prefix alone.
	got, undecided = parseEnvironmentsList([]byte("@comment\n@EXPLICIT\n/home/alice/envs/f\n"))
	wantUndecided = [][]string{{"@comment"}}
	if !reflect.DeepEqual(got, []string{"@EXPLICIT", "/home/alice/envs/f"}) ||
		!reflect.DeepEqual(undecided, wantUndecided) {
		t.Errorf("got %q, undecided %q, want @EXPLICIT and envs/f and undecided %q", got, undecided,
			wantUndecided)
	}
}

// TestParseRecordAllocationIsBounded: a record at the size cap made almost entirely of files and
// paths_data is parsed without copying them, so it allocates a small fraction of its size.
func TestParseRecordAllocationIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	entry := `"lib/python3.12/site-packages/package/module_0000.py",`
	path := `{"_path": "lib/python3.12/site-packages/package/module_0000.py", "path_type": "hardlink", ` +
		`"sha256": "00", "size_in_bytes": 7},`
	for key, item := range map[string]string{"files": entry, "paths_data": path} {
		items := "[" + strings.TrimSuffix(strings.Repeat(item, (maxRecordSize-1024)/len(item)), ",") + "]"
		if key == "paths_data" {
			items = `{"paths_version": 1, "paths": ` + items + "}"
		}
		data := []byte(record(map[string]string{key: items}))
		if len(data) > maxRecordSize {
			t.Fatalf("%s fixture is %d bytes, over the cap", key, len(data))
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		result := parseRecord(opensslFile, data)
		runtime.ReadMemStats(&after)
		if result.outcome != recordListed {
			t.Fatalf("%s: outcome %d, want listed", key, result.outcome)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Errorf("%s: allocated %d bytes for a %d-byte record, want at most 1 MiB", key, allocated, len(data))
		}
	}
}

// TestALongSubdirOrDigestIsNotDecoded: a subdir, md5 or sha256 whose JSON text cannot decode to a
// value short enough to report is dropped and counted without being decoded, so a record at the
// size cap allocates a small fraction of its size.
func TestALongSubdirOrDigestIsNotDecoded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation, so the run without it checks this")
	}
	long := `"` + strings.Repeat("a", maxRecordSize-4096) + `"`
	for _, key := range []string{"subdir", "md5", "sha256"} {
		data := []byte(record(map[string]string{key: long}))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		result := parseRecord(opensslFile, data)
		runtime.ReadMemStats(&after)
		if result.outcome != recordListed || result.droppedValues != 1 {
			t.Fatalf("%s: outcome %d, dropped %d, want listed with one value dropped", key, result.outcome,
				result.droppedValues)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
			t.Errorf("%s: allocated %d bytes for a %d-byte record, want at most 1 MiB", key, allocated, len(data))
		}
	}
	for _, value := range []string{`"osx-arm64"`, `"osx-arm64"`} {
		data := []byte(record(map[string]string{"subdir": value,
			"channel": `"https://conda.anaconda.org/conda-forge/osx-arm64"`}))
		if result := parseRecord(opensslFile, data); result.entry.Subdir != "osx-arm64" ||
			result.entry.Channel != "https://conda.anaconda.org/conda-forge" {
			t.Errorf("subdir %s: subdir %q, channel %q, want osx-arm64 and the channel without it", value,
				result.entry.Subdir, result.entry.Channel)
		}
	}
}

// TestPixiMarkerValid: the markers pixi v0.87.0 writes are accepted, and a marker its derived
// deserializer refuses, or one this table cannot establish it reads, is not.
func TestPixiMarkerValid(t *testing.T) {
	base := `"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.87.0", "environment_lock_file_hash": "00"`
	for marker, want := range map[string]bool{
		`{` + base + `}`: true,
		`{` + base + `, "resolved_platform": null, "minimum_supported_platform": null}`:                                                                            true,
		`{` + base + `, "resolved_platform": {"name": "osx-arm64", "subdir": "osx-arm64", "virtual_packages": ["__osx=14.5=0", "__unix=0=0", "__archspec=1=m1"]}}`: true,
		`{` + base + `, "minimum_supported_platform": {"subdir": "linux-64", "requirements": ["__glibc >=2.17", "not a spec"]}}`:                                   true,
		`{` + base + `, "source_fingerprints": {"tool": 18446744073709551615}, "detector_virtual_packages": {}, "unknown": [1]}`:                                   true,
		`{` + base + `, "detector_virtual_packages": {"__cuda": null, "__test_missing": null}}`:                                                                    true,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12.4", "build_string": "0"}}}`:                                                        true,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "3", "build_string": "0", "extra": 1}, "__test_missing": null}}`:                       true,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12.4"}}}`:                                                                             false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"build_string": "0"}}}`:                                                                           false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12.4", "version": "12.5", "build_string": "0"}}}`:                                     false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": 12, "build_string": "0"}}}`:                                                            false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12.4a", "build_string": "0"}}}`:                                                       false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12=0", "build_string": "0"}}}`:                                                        false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "99999999999999999999", "build_string": "0"}}}`:                                        false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": {"version": "12.4", "build_string": null}}}`:                                                       false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": ["12.4", "0"]}}`:                                                                                   false,
		`{` + base + `, "detector_virtual_packages": {"__cuda": null, "__glibc": "2.17"}}`:                                                                         false,
		`{` + base + `, "detector_virtual_packages": {"not a name": null}}`:                                                                                        false,
		`{` + base + `, "detector_virtual_packages": {"": null}}`:                                                                                                  false,
		`{` + base + `, "detector_virtual_packages": null}`:                                                                                                        false,
		`{` + base + `, "detector_virtual_packages": []}`:                                                                                                          false,
		`{` + base + `, "source_fingerprints": {"tool": 18446744073709551616}}`:                                                                                    false,
		`{` + base + `, "source_fingerprints": {"tool": 1.0}}`:                                                                                                     false,
		`{` + base + `, "source_fingerprints": null}`:                                                                                                              false,
		`{` + base + `, "resolved_platform": {"name": "osx", "subdir": "osx-arm64", "virtual_packages": []}}`:                                                      false,
		`{` + base + `, "resolved_platform": {"subdir": "osx-arm64"}}`:                                                                                             false,
		`{` + base + `, "resolved_platform": {"subdir": "osx-arm64", "virtual_packages": ["__osx=x"]}}`:                                                            false,
		`{` + base + `, "resolved_platform": {"subdir": "linux-64", "virtual_packages": ["__cuda=99999999999999999999=0"]}}`:                                       false,
		`{` + base + `, "resolved_platform": {"subdir": "linux-64", "virtual_packages": ["__cuda=18446744073709551615=0"]}}`:                                       true,
		`{` + base + `, "minimum_supported_platform": {"subdir": "linux-64", "requirements": null}}`:                                                               false,
		`{` + base + `, "environment_lock_file_hash": "01"}`:                                                                                                       false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.87.0", "environment_lock_file_hash": null}`:                           false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.24.0"}`:                                                               true,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.27.1"}`:                                                               true,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.35.0"}`:                                                               true,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.36.0"}`:                                                               false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.87.0"}`:                                                               false,
		`{"manifest_path": "/a/pixi.toml", "pixi_version": "0.27.1"}`:                                                                                              false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.27.1", "environment_lock_file_hash": null}`:                           false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "default", "pixi_version": "0.27.1", "resolved_platform": null}`:                                    false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "\ud800", "pixi_version": "0.87.0", "environment_lock_file_hash": "00"}`:                            false,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "\ud83d\ude00", "pixi_version": "0.87.0", "environment_lock_file_hash": "00"}`:                      true,
		`{"manifest_path": "/a/pixi.toml", "environment_name": "\\ud800", "pixi_version": "0.87.0", "environment_lock_file_hash": "00"}`:                           true,
	} {
		if got := pixiMarkerValid([]byte(marker)); got != want {
			t.Errorf("pixiMarkerValid(%s) = %v, want %v", marker, got, want)
		}
	}
}

// TestPublishWithholdsAJoinedCredential: a name, version and build that each pass their checks
// but join into a known credential format are not published, in their columns or as source_file.
func TestPublishWithholdsAJoinedCredential(t *testing.T) {
	key := strings.Repeat("a", 24)
	published := publish(row{ProjectPath: "/opt/env", Entry: condaEntry{Name: "sk", Version: "proj",
		Build: key, RecordFile: "sk-proj-" + key + ".json", Environment: "/opt/env",
		Source: sourceSystemLocation}})
	for _, column := range []string{"package_name", "version", "build", "source_file"} {
		if published[column] != "" {
			t.Errorf("%s = %q, want it withheld", column, published[column])
		}
	}
}

// TestLocationPartsCopiesTheHost: the host reported for a url is a copy, not a slice of the url,
// so a row does not keep a url of up to the 32 MiB record cap alive.
func TestLocationPartsCopiesTheHost(t *testing.T) {
	location := "https://conda.anaconda.org/conda-forge/osx-arm64/" + strings.Repeat("a", 1<<20) + ".conda"
	kind, host, ok := locationParts(location)
	if kind != kindRemote || host != "conda.anaconda.org" || !ok {
		t.Fatalf("locationParts = %q, %q, %v, want remote conda.anaconda.org", kind, host, ok)
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(location)))
	if at := uintptr(unsafe.Pointer(unsafe.StringData(host))); at >= start && at < start+uintptr(len(location)) {
		t.Error("the host shares the url's memory, want a copy")
	}
}

// TestAURLASubdirIsDerivedFromIsChecked: conda derives an absent subdir as Channel(url).subdir,
// so a url conda may fail to build a channel from leaves a record with no subdir undecided, and
// one with a subdir and a channel only dropped.
func TestAURLASubdirIsDerivedFromIsChecked(t *testing.T) {
	url := `"https://repo.example:65536/conda-forge/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"subdir": "", "url": url}))); outcomeOf(got) != outcomeUndecided || !got.subdirMissing {
		t.Errorf("no subdir: %+v, want undecided", got)
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"url": url}))); outcomeOf(got) != recordListed {
		t.Errorf("a subdir and a channel: %+v, want listed decided", got)
	}
}

// TestALongChannelOrURLIsWithheld: a channel or url longer than maxLocationLen is not decoded or
// parsed, and is withheld and counted, even in a form that is otherwise reported. Such a channel,
// or such a url in a record with no channel or no subdir, is not checked as conda would build a
// channel from it, so the record is undecided.
func TestALongChannelOrURLIsWithheld(t *testing.T) {
	long := strings.Repeat("a", maxLocationLen)
	longURL := `"https://conda.anaconda.org/conda-forge/osx-arm64/` + long + `.conda"`
	url := parseRecord(opensslFile, []byte(record(map[string]string{"url": longURL})))
	if outcomeOf(url) != recordListed || url.entry.URLKind != "" || url.entry.URLHost != "" || url.droppedValues != 1 {
		t.Errorf("long url: %+v, want listed decided with no url_kind or url_host and one value dropped", url)
	}
	channel := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"/` + long + `"`})))
	if outcomeOf(channel) != outcomeUndecided || channel.entry.Channel != "" || channel.droppedValues != 1 {
		t.Errorf("long local channel: %+v, want listed undecided with no channel and one value dropped", channel)
	}
	for _, missing := range []string{"channel", "subdir"} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{missing: "", "url": longURL})))
		if outcomeOf(got) != outcomeUndecided || got.droppedValues != 1 {
			t.Errorf("long url with no %s: %+v, want listed undecided with one value dropped", missing, got)
		}
	}
}

// TestParseRecordFieldsCondaCannotBox: a record whose field PrefixRecord cannot box is one conda
// list refuses, so it is unparsed, a form each field type accepts is listed, and a form conda may
// accept or refuse, which this table does not model, is listed undecided. A key PrefixRecord does
// not declare is ignored.
func TestParseRecordFieldsCondaCannotBox(t *testing.T) {
	for name, testCase := range map[string]struct {
		key, value string
		want       recordOutcome
	}{
		"a string size":                   {"size", `"10"`, recordUnparsed},
		"a float size":                    {"size", `10.5`, recordUnparsed},
		"an integer size":                 {"size", `10`, recordListed},
		"a null size":                     {"size", `null`, recordListed},
		"a boolean size":                  {"size", `true`, recordListed},
		"a string legacy_bz2_size":        {"legacy_bz2_size", `"1"`, recordUnparsed},
		"a string timestamp":              {"timestamp", `"2024-01-01"`, recordUnparsed},
		"an empty string timestamp":       {"timestamp", `""`, recordUnparsed},
		"a float timestamp":               {"timestamp", `1729853117.5`, recordListed},
		"a millisecond timestamp":         {"timestamp", `1729853117000`, recordListed},
		"a 311-digit timestamp":           {"timestamp", strings.Repeat("9", 311), recordListed},
		"a 312-digit timestamp":           {"timestamp", "1" + strings.Repeat("0", 311), recordListed},
		"the largest that divides":        {"timestamp", new(big.Int).Sub(minRefusedTimestamp, big.NewInt(1)).String(), recordListed},
		"the least that overflows":        {"timestamp", minRefusedTimestamp.String(), recordUnparsed},
		"a 312-digit one that overflows":  {"timestamp", "9" + strings.Repeat("0", 311), recordUnparsed},
		"a 313-digit timestamp":           {"timestamp", "1" + strings.Repeat("0", 312), recordUnparsed},
		"1 and 400 zeros indexed":         {"indexed_timestamp", "1" + strings.Repeat("0", 400), recordUnparsed},
		"a negative 400-digit timestamp":  {"timestamp", "-1" + strings.Repeat("0", 400), recordListed},
		"a float past the largest":        {"timestamp", `1e400`, recordListed},
		"a long float timestamp":          {"timestamp", "1" + strings.Repeat("0", 400) + ".0", recordListed},
		"a null timestamp":                {"timestamp", `null`, recordListed},
		"an array indexed_timestamp":      {"indexed_timestamp", `[1]`, recordUnparsed},
		"a noarch conda does not know":    {"noarch", `"java"`, recordUnparsed},
		"a noarch with one letter off":    {"noarch", `"pythn"`, recordUnparsed},
		"a noarch boolify reads":          {"noarch", `"yes"`, recordListed},
		"a noarch boolify reads as none":  {"noarch", `" None "`, recordListed},
		"a noarch of digits":              {"noarch", `"1.0"`, recordListed},
		"an empty noarch":                 {"noarch", `""`, recordListed},
		"a noarch complex may read":       {"noarch", `"1e5"`, outcomeUndecided},
		"a noarch complex may refuse":     {"noarch", `"1+"`, outcomeUndecided},
		"a noarch that is not ASCII":      {"noarch", `"pyth\u00f6n"`, outcomeUndecided},
		"noarch Python, lowercased":       {"noarch", `"Python"`, recordListed},
		"a noarch object":                 {"noarch", `{"type": "python"}`, recordUnparsed},
		"a noarch number":                 {"noarch", `1`, recordUnparsed},
		"noarch python":                   {"noarch", `"python"`, recordListed},
		"noarch true":                     {"noarch", `true`, recordListed},
		"a package_type conda lacks":      {"package_type", `"wheel"`, recordUnparsed},
		"package_type noarch_python":      {"package_type", `"noarch_python"`, recordListed},
		"package_type NOARCH_PYTHON":      {"package_type", `"NOARCH_PYTHON"`, recordListed},
		"an escaped package_type":         {"package_type", escapedJSON("noarch_python"), recordListed},
		"the longest escaped one":         {"package_type", escapedJSON("VIRTUAL_PYTHON_EGG_UNMANAGEABLE"), recordListed},
		"an escaped one with a space":     {"package_type", escapedJSON("VIRTUAL_PYTHON_EGG_UNMANAGEABLE "), recordUnparsed},
		"an escaped platform":             {"platform", escapedJSON("emscripten"), recordListed},
		"a platform conda lacks":          {"platform", `"plan9"`, recordUnparsed},
		"platform osx":                    {"platform", `"osx"`, recordListed},
		"platform darwin":                 {"platform", `"darwin"`, recordListed},
		"a depends string":                {"depends", `"python >=3.12"`, recordUnparsed},
		"a depends number item":           {"depends", `["python", 3]`, recordUnparsed},
		"a null depends":                  {"depends", `null`, recordUnparsed},
		"a depends object":                {"depends", `{"python >=3.12": 1}`, recordListed},
		"an empty depends object":         {"depends", `{}`, recordListed},
		"a constrains object":             {"constrains", `{"zlib <2": null}`, recordListed},
		"a flags object":                  {"flags", `{"a": 1}`, recordListed},
		"a requested_specs object":        {"requested_specs", `{"openssl": 1}`, recordListed},
		"a features object":               {"features", `{"mkl": 1}`, recordListed},
		"a track_features object":         {"track_features", `{"mkl": 1}`, recordListed},
		"a depends of strings":            {"depends", `["python >=3.12", "zlib"]`, recordListed},
		"an empty constrains":             {"constrains", `[ ]`, recordListed},
		"a null constrains":               {"constrains", `null`, recordUnparsed},
		"a null flags":                    {"flags", `null`, recordListed},
		"a string track_features":         {"track_features", `"mkl blas"`, recordListed},
		"a null features":                 {"features", `null`, recordUnparsed},
		"a features number item":          {"features", `[1]`, recordUnparsed},
		"an object license":               {"license", `{"spdx": "MIT"}`, recordUnparsed},
		"an array auth":                   {"auth", `["alice"]`, recordUnparsed},
		"a number license":                {"license", `7`, recordListed},
		"a string extra_depends":          {"extra_depends", `"x"`, recordUnparsed},
		"an object extra_depends":         {"extra_depends", `{"a": ["b"]}`, recordListed},
		"a requested_specs string":        {"requested_specs", `"openssl"`, recordUnparsed},
		"a null requested_specs":          {"requested_specs", `null`, recordListed},
		"a requested_spec array":          {"requested_spec", `["openssl"]`, recordUnparsed},
		"a null filename alias":           {"filename", `null`, recordUnparsed},
		"a null fn":                       {"fn", `null`, recordListed},
		"a files object":                  {"files", `{"bin/openssl": 1}`, recordListed},
		"a files number item":             {"files", `["bin/openssl", 7]`, recordUnparsed},
		"a paths_data array":              {"paths_data", `[]`, recordUnparsed},
		"a link string":                   {"link", `"hardlink"`, recordUnparsed},
		"a null link":                     {"link", `null`, recordListed},
		"an empty link":                   {"link", `{}`, recordUnparsed},
		"a link with a null source":       {"link", `{"source": null}`, recordUnparsed},
		"a link conda writes":             {"link", `{"source": "/opt/pkgs/x", "type": 1}`, recordListed},
		"a link type name":                {"link", `{"source": "/opt/pkgs/x", "type": "Hard-Link"}`, recordListed},
		"a link type true":                {"link", `{"source": "/opt/pkgs/x", "type": true}`, recordListed},
		"a link type false":               {"link", `{"source": "/opt/pkgs/x", "type": false}`, recordUnparsed},
		"a link type float":               {"link", `{"source": "/opt/pkgs/x", "type": 2.0}`, recordListed},
		"a link type float exponent":      {"link", `{"source": "/opt/pkgs/x", "type": 3e0}`, recordListed},
		"a link type fraction":            {"link", `{"source": "/opt/pkgs/x", "type": 1.5}`, recordUnparsed},
		"a link type zero":                {"link", `{"source": "/opt/pkgs/x", "type": 0}`, recordUnparsed},
		"a link type five":                {"link", `{"source": "/opt/pkgs/x", "type": 5}`, recordUnparsed},
		"a link type past every float":    {"link", `{"source": "/opt/pkgs/x", "type": 1e400}`, recordUnparsed},
		"a link type name conda lacks":    {"link", `{"source": "/opt/pkgs/x", "type": "bogus"}`, recordUnparsed},
		"a long link type name":           {"link", `{"source": "/opt/pkgs/x", "type": "h` + strings.Repeat("-", 100) + `ardlink"}`, recordListed},
		"a link type that is not ASCII":   {"link", `{"source": "/opt/pkgs/x", "type": "hardlin\u212a"}`, outcomeUndecided},
		"a link type object":              {"link", `{"source": "/opt/pkgs/x", "type": {}}`, recordUnparsed},
		"a link type array":               {"link", `{"source": "/opt/pkgs/x", "type": []}`, recordUnparsed},
		"a link with an object source":    {"link", `{"source": {}}`, recordUnparsed},
		"an empty paths_data":             {"paths_data", `{}`, recordUnparsed},
		"paths_data with no paths":        {"paths_data", `{"paths_version": 1}`, recordUnparsed},
		"paths_data with a string paths":  {"paths_data", `{"paths_version": 1, "paths": "x"}`, recordUnparsed},
		"paths_data with an empty object": {"paths_data", `{"paths_version": 1, "paths": { }}`, recordListed},
		"paths_data with an object paths": {"paths_data", `{"paths_version": 1, "paths": {"bin/x": {}}}`, recordUnparsed},
		"a path with no path_type":        {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x"}]}`, recordUnparsed},
		"a path that is a string":         {"paths_data", `{"paths_version": 1, "paths": ["bin/x"]}`, recordUnparsed},
		"a path with a member named self": {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hardlink", "self": 1}]}`, recordUnparsed},
		"a path type conda lacks":         {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hard"}]}`, recordUnparsed},
		"a path type that is a number":    {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": 1}]}`, recordUnparsed},
		"a file mode conda lacks":         {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hardlink", "file_mode": "invalid"}]}`, recordUnparsed},
		"a null file mode":                {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hardlink", "file_mode": null}]}`, recordListed},
		"a string size_in_bytes":          {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hardlink", "size_in_bytes": "1"}]}`, recordUnparsed},
		"paths conda writes": {"paths_data", `{"paths_version": 1, "paths": [{"_path": "bin/x", "path_type": "hardlink",
			"sha256": "00", "sha256_in_prefix": "00", "size_in_bytes": 7, "file_mode": "text", "prefix_placeholder": "/opt",
			"no_link": false, "inode_paths": ["bin/y"], "original_path": 1}, {"_path": "lib", "path_type": "directory"}]}`, recordListed},
		"a paths_data with a member named self": {"paths_data", `{"paths_version": 1, "paths": [], "self": 1}`, recordListed},
		"a member named self":                   {"self", `1`, recordUnparsed},
		"a key conda does not read":             {"purls", `{"a": 1}`, recordListed},
		"an object package_tarball path":        {"package_tarball_full_path", `{}`, recordUnparsed},
	} {
		data := strings.TrimSuffix(record(nil), "}") + `, "` + testCase.key + `": ` + testCase.value + "}"
		if got := parseRecord(opensslFile, []byte(data)); outcomeOf(got) != testCase.want {
			t.Errorf("%s: outcome %d, want %d", name, outcomeOf(got), testCase.want)
		}
	}
}

// escapedJSON is the JSON string of value, ASCII, with each byte written as a `\u00XX` escape, its
// longest form.
func escapedJSON(value string) string {
	var escaped strings.Builder
	escaped.WriteByte('"')
	for index := 0; index < len(value); index++ {
		fmt.Fprintf(&escaped, `\u%04x`, value[index])
	}
	escaped.WriteByte('"')
	return escaped.String()
}

// TestALibmambaRevisionWithANonASCIICommandIsMamba: libmamba's version marker decides a
// revision's tool whatever its command is, so a micromamba command naming an environment with a
// non-ASCII name keeps the history decided, while the same command in a conda revision leaves it
// undecided.
func TestALibmambaRevisionWithANonASCIICommandIsMamba(t *testing.T) {
	revision := "==> 2026-12-01 16:40:02 <==\n# cmd: micromamba install -n café zlib\n" +
		"# conda version: %s\n+conda-forge/osx-arm64::zlib-1.3.1-h8359307_2\n"
	mamba := parseHistory([]byte(strings.Replace(revision, "%s", libmambaCondaVersion, 1)))
	if mamba.undecided || mamba.linkedBy["zlib-1.3.1-h8359307_2"] != linkedByMamba {
		t.Errorf("libmamba revision: %+v, want zlib linked by mamba", mamba)
	}
	conda := parseHistory([]byte(strings.Replace(revision, "%s", "26.11.0", 1)))
	if !conda.undecided {
		t.Errorf("conda revision: %+v, want undecided", conda)
	}
}

// TestAWholeStateRevisionReplacesEarlierLinks: a revision of whole-state lines replaces the dists
// before it, as History.construct_states does, so a package an earlier `+` line linked and the
// whole state leaves out is not attributed, while a revision with no package line, a transaction
// that changed no dist, keeps the earlier tool, and a revision mixing `+` lines with a dist line,
// which construct_states refuses, leaves the history undecided.
func TestAWholeStateRevisionReplacesEarlierLinks(t *testing.T) {
	head := "==> 2026-12-01 10:00:00 <==\n# cmd: /bin/conda install demo\n# conda version: 26.11.0\n"
	mamba := "==> 2026-12-01 10:00:00 <==\n# cmd: micromamba install demo\n# conda version: 3.8.0\n"
	for name, testCase := range map[string]struct {
		history   string
		want      map[string]string
		undecided bool
	}{
		"a later whole state without demo": {condaCreated + head + "+conda-forge/osx-arm64::demo-1.0-0\n" + head +
			"conda-forge/osx-arm64::zlib-1.3.1-0\n", map[string]string{"zlib-1.3.1-0": ""}, false},
		"a later revision with no package line": {condaCreated + mamba + "+conda-forge/osx-arm64::demo-1.0-0\n" + mamba,
			map[string]string{"demo-1.0-0": linkedByMamba, "base0-1.0-0": ""}, false},
		"a link after the whole state": {condaCreated + head + "zlib-1.3.1-0\n" + mamba + "+conda-forge/osx-arm64::demo-1.0-0\n",
			map[string]string{"zlib-1.3.1-0": "", "demo-1.0-0": linkedByMamba}, false},
		"a mixed revision is undecided": {head + "+conda-forge/osx-arm64::demo-1.0-0\n" + head +
			"zlib-1.3.1-0\n+conda-forge/osx-arm64::xz-5.6.3-0\n", map[string]string{}, true},
	} {
		got := parseHistory([]byte(testCase.history))
		if !reflect.DeepEqual(got.linkedBy, testCase.want) || got.undecided != testCase.undecided {
			t.Errorf("%s: linked by %v, undecided %v, want %v, undecided %v", name, got.linkedBy, got.undecided,
				testCase.want, testCase.undecided)
		}
	}
}

// TestAnEmptyBuildIsListed: conda builds a record with an empty build string and names its file
// `<name>-<version>-.json`, so it is listed, and a build with a hyphen is still not.
func TestAnEmptyBuildIsListed(t *testing.T) {
	data := record(map[string]string{"name": `"demo"`, "version": `"1.0"`, "build": `""`})
	got := parseRecord("demo-1.0-.json", []byte(data))
	if got.outcome != recordListed || got.entry.Build != "" || got.entry.Name != "demo" ||
		got.entry.Version != "1.0" || got.undecided || got.droppedValues != 0 {
		t.Errorf("empty build: %+v, want demo 1.0 listed with an empty build", got)
	}
	if !validRecordFile("demo-1.0-.json") {
		t.Errorf("demo-1.0-.json is not a reportable record file name")
	}
	if got := parseRecord("demo-1.0-.json", []byte(record(map[string]string{"name": `"demo"`,
		"version": `"1.0"`, "build": `"0"`}))); got.outcome != recordIgnored {
		t.Errorf("a build of 0 in demo-1.0-.json: %+v, want it ignored", got)
	}
	if validBuild("a-b") {
		t.Errorf("a build with a hyphen is valid")
	}
}

// TestAClsMemberIsRefused: a member named cls is a second value for the cls parameter of
// EntityType.__call__ or Channel.__new__, so conda raises TypeError for it at the record, in link,
// paths_data or a path item, and in a channel object, whatever the value is.
func TestAClsMemberIsRefused(t *testing.T) {
	for name, members := range map[string]map[string]string{
		"a record":                  {"extra": `null, "cls": null`},
		"link":                      {"extra": `null, "link": {"source": "/pkgs/x", "cls": 1}`},
		"paths_data":                {"paths_data": `{"paths_version": 1, "paths": [], "cls": 1}`},
		"a path item":               {"paths_data": `{"paths_version": 1, "paths": [{"_path": "a", "path_type": "hardlink", "cls": 1}]}`},
		"a channel object":          {"channel": `{"name": "conda-forge", "cls": 1}`},
		"a channel object channels": {"channel": `{"name": "x", "channels": [], "cls": 1}`},
	} {
		if got := parseRecord(opensslFile, []byte(record(members))); got.outcome != recordUnparsed {
			t.Errorf("cls in %s: outcome %d, want unparsed", name, outcomeOf(got))
		}
	}
}

// TestALocalPathWithAPercentIsWithheld: conda percent-decodes a local channel's name and raises
// for escapes that are not UTF-8 or for a non-ASCII name with an escape, so a local channel with
// a `%` leaves the record undecided, and a local url with one is not reported as local.
func TestALocalPathWithAPercentIsWithheld(t *testing.T) {
	for _, channel := range []string{`"file:///tmp/%ff"`, `"/tmp/%ff"`, `"file:///C:/%ff"`,
		`"file:///tmp/café%20"`, `"/tmp/ok%20dir"`, `"file:///%2Ffileserver.corp/share/chan"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %s: %+v, want listed undecided with no channel", channel, got)
		}
	}
	for _, location := range []string{`"file:///tmp/%ff/x.conda"`, `"file:///tmp/café%20/x.conda"`,
		`"file:///tmp/a%20b/x.conda"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"url": location})))
		if got.outcome != recordListed || got.entry.URLKind != "" || got.droppedValues != 1 {
			t.Errorf("url %s: %+v, want url_kind withheld and counted", location, got)
		}
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"file:///tmp/chan"`,
		"url": `"file:///tmp/chan/x.conda"`}))); outcomeOf(got) != recordListed || got.entry.URLKind != kindLocal {
		t.Errorf("a local channel and url without a %%: %+v, want listed and local", got)
	}
}

// TestALocalPathOutsideTheSafeBytesIsUndecided: a local channel is decided only when every byte
// of its path is in a small allowlist, so a lone surrogate, which Go's JSON decoder reads as
// U+FFFD and conda's path_to_url raises for, and a tab, carriage return or line feed, which
// CPython's urlsplit removes, making `/\n/server/share` a UNC share, leave the record undecided.
// A local url with such a byte is not reported as local, and a path with a space is local.
func TestALocalPathOutsideTheSafeBytesIsUndecided(t *testing.T) {
	for _, channel := range []string{`"/tmp/\ud800"`, `"C:/\ud800"`, `"file:///\n/server/share"`,
		`"/\n/server/share"`, `"file:///\t"`, `"/\r/server/share"`, `"/tmp/a:b"`, `"/tmp/café"`,
		`"/tmp/a\u0000b"`, `"/tmp/a!b"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %s: %+v, want listed undecided with no channel", channel, got)
		}
	}
	for _, location := range []string{`"file:///\t/server/share/x.conda"`, `"file:///tmp/a:b/x.conda"`,
		`"file:///tmp/\ud800/x.conda"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"url": location})))
		if got.outcome != recordListed || got.entry.URLKind != "" || got.droppedValues != 1 {
			t.Errorf("url %s: %+v, want url_kind withheld and counted", location, got)
		}
	}
	for _, channel := range []string{`"C:/Users/Alice Smith/conda-bld"`, `"/home/alice/my_chan-1.0+x@y~z"`,
		`"file:///C:/conda-bld"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel,
			"url": `"file:///home/alice/conda bld/x.conda"`})))
		if outcomeOf(got) != recordListed || got.droppedValues != 0 || got.entry.URLKind != kindLocal {
			t.Errorf("channel %s: %+v, want listed, decided and local", channel, got)
		}
	}
	if !localChannel("/home/alice/conda-bld") || localChannel("/\t/server/share") {
		t.Errorf("localChannel does not apply the allowlist")
	}
}

// TestALocalChannelWithATokenPathIsWithheld: conda's split_anaconda_token removes the first
// `/t/<token>` from a local path or file URL channel, so such a channel is not read as local and
// is withheld and counted, leaving the record's environment incomplete, rather than listed as a
// decided local channel.
func TestALocalChannelWithATokenPathIsWithheld(t *testing.T) {
	for _, channel := range []string{"/t/tok", "/t/tok@example.com/a", "/a/t/tok/b", "C:/t/tok/a",
		"file:///t/tok", "file:///t/", "file:///t/tok@example.com/a", "file:///a/t/tok/b",
		"file:///C:/t/tok/a"} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"` + channel + `"`})))
		if got.outcome != recordListed || got.entry.Channel != "" ||
			(got.droppedValues == 0 && !got.undecided) {
			t.Errorf("channel %s: %+v, want listed with the channel withheld and counted", channel, got)
		}
	}
	if !localChannel("/home/alice/t") || !localChannel("/home/alice/tt/conda-bld") {
		t.Errorf("localChannel refuses a path with no /t/ segment")
	}
}

// TestARecordJSONLoadsDecodesOtherwiseIsUndecided: conda passes a record's bytes to json.loads,
// which decodes UTF-16 and UTF-32, with or without a byte order mark, and UTF-8 with encoded
// surrogates, so such a record is undecided rather than unparsed, and is not decoded.
func TestARecordJSONLoadsDecodesOtherwiseIsUndecided(t *testing.T) {
	text := record(nil)
	utf16 := func(bigEndian bool, mark bool) []byte {
		var out []byte
		if mark {
			if bigEndian {
				out = append(out, 0xfe, 0xff)
			} else {
				out = append(out, 0xff, 0xfe)
			}
		}
		for _, char := range []byte(text) {
			if bigEndian {
				out = append(out, 0, char)
			} else {
				out = append(out, char, 0)
			}
		}
		return out
	}
	utf32le := []byte{0xff, 0xfe, 0, 0}
	for _, char := range []byte(text) {
		utf32le = append(utf32le, char, 0, 0, 0)
	}
	surrogate := []byte(record(map[string]string{"extra": "\"\xed\xa0\x80\""}))
	for name, data := range map[string][]byte{"UTF-16 LE with a mark": utf16(false, true),
		"UTF-16 BE with a mark": utf16(true, true), "UTF-16 LE without a mark": utf16(false, false),
		"UTF-16 BE without a mark": utf16(true, false), "UTF-32 LE with a mark": utf32le,
		"UTF-8 with an encoded surrogate": surrogate} {
		if got := parseRecord(opensslFile, data); got.outcome != recordUndecoded {
			t.Errorf("%s: outcome %d, want undecoded", name, got.outcome)
		}
	}
	for name, data := range map[string]string{"invalid UTF-8": record(map[string]string{"extra": "\"\xff\""}),
		"a truncated surrogate": record(map[string]string{"extra": "\"\xed\xa0\""}),
		"one byte":              "{"} {
		if got := parseRecord(opensslFile, []byte(data)); got.outcome != recordUnparsed {
			t.Errorf("%s: outcome %d, want unparsed", name, got.outcome)
		}
	}
}

// TestAMixedRevisionLeavesTheHistoryUndecided: construct_states raises for a line without a `+`
// or `-` in a revision that has one, and History.update then writes nothing more, so any revision
// mixing both forms, in either order, leaves the whole history undecided.
func TestAMixedRevisionLeavesTheHistoryUndecided(t *testing.T) {
	head := "==> 2026-12-01 10:00:00 <==\n# cmd: /bin/conda install demo\n# conda version: 26.11.0\n"
	for name, history := range map[string]string{
		"a link then a state line": head + "+conda-forge/osx-arm64::demo-1.0-0\nother-1.0-0\n",
		"a state line then a link": head + "other-1.0-0\n+conda-forge/osx-arm64::demo-1.0-0\n",
		"an earlier mixed revision": head + "-x-1-0\nother-1.0-0\n" + head +
			"+conda-forge/osx-arm64::demo-1.0-0\n",
	} {
		if got := parseHistory([]byte(history)); !got.undecided || len(got.linkedBy) != 0 {
			t.Errorf("%s: %+v, want undecided", name, got)
		}
	}
}

// TestAHistoryLineWithTwoSeparatorsIsWithheld: conda splits a dist at its first `::` and this
// table at its last, so a `+` line with more than one `::` withholds linked_by and is counted.
func TestAHistoryLineWithTwoSeparatorsIsWithheld(t *testing.T) {
	head := "==> 2026-12-01 10:00:00 <==\n# cmd: micromamba install demo\n# conda version: 3.8.0\n"
	got := parseHistory([]byte(condaCreated + head + "+weird::name/noarch::openssl-3.0-0\n+conda-forge/noarch::zlib-1.3.1-0\n"))
	if got.linkedBy["openssl-3.0-0"] != "" || !got.lineAmbiguous["openssl-3.0-0"] ||
		got.linkedBy["zlib-1.3.1-0"] != linkedByMamba || got.lineAmbiguous["zlib-1.3.1-0"] {
		t.Errorf("got %+v, want openssl withheld and counted, zlib mamba", got)
	}
	// A later line with one `::` is the package's third line, so it is withheld as one that may
	// restate it, not as ambiguous.
	again := parseHistory([]byte(head + "+a::b::openssl-3.0-0\n" + head + "-a::b::openssl-3.0-0\n" +
		head + "+conda-forge::openssl-3.0-0\n"))
	if again.linkedBy["openssl-3.0-0"] != "" || again.lineAmbiguous["openssl-3.0-0"] ||
		!again.relinkUnconfirmed["openssl-3.0-0"] {
		t.Errorf("a later plain line: %+v, want withheld and counted as unconfirmed", again)
	}
}

// TestALinkAfterAnEmptyRevisionMayBeARestatement: construct_states reads a revision with no
// package line as an empty state, so conda's next revision writes a `+` line for every dist the
// environment holds, and one for a dist the state before already held does not establish who
// linked it. A dist that state did not hold is a new link, and a libmamba revision writes only
// its own links.
func TestALinkAfterAnEmptyRevisionMayBeARestatement(t *testing.T) {
	conda := func(cmd string) string {
		return "==> 2026-12-01 10:00:00 <==\n# cmd: /bin/conda " + cmd + "\n# conda version: 26.11.0\n"
	}
	mamba := "==> 2026-12-01 10:00:00 <==\n# cmd: micromamba install demo\n# conda version: 3.8.0\n"
	history := mamba + "+conda-forge/osx-arm64::demo-1.0-0\n" + conda("install --force-reinstall x") +
		conda("install new") + "+conda-forge/osx-arm64::demo-1.0-0\n+conda-forge/osx-arm64::new-1.0-0\n"
	got := parseHistory([]byte(history))
	// new may have been linked by a tool that writes no history, as conda's revision after the
	// empty one has a `+` line for every package the environment holds.
	if got.linkedBy["demo-1.0-0"] != "" || !got.relinkUnconfirmed["demo-1.0-0"] ||
		got.linkedBy["new-1.0-0"] != "" || !got.relinkUnconfirmed["new-1.0-0"] {
		t.Errorf("conda after an empty revision: %+v, want demo and new withheld and counted", got)
	}
	// A dist with a second line in the history is withheld, whichever tool wrote it and whatever
	// line came before.
	libmamba := parseHistory([]byte(mamba + "+conda-forge/osx-arm64::demo-1.0-0\n" + mamba + mamba +
		"+conda-forge/osx-arm64::demo-1.0-0\n"))
	if libmamba.linkedBy["demo-1.0-0"] != "" || !libmamba.relinkUnconfirmed["demo-1.0-0"] {
		t.Errorf("libmamba after an empty revision: %+v, want withheld and counted", libmamba)
	}
	plain := parseHistory([]byte(conda("create -n env demo") + "+conda-forge/osx-arm64::demo-1.0-0\n" +
		conda("remove demo") + "-conda-forge/osx-arm64::demo-1.0-0\n" + conda("install demo") +
		"+conda-forge/osx-arm64::demo-1.0-0\n"))
	if plain.linkedBy["demo-1.0-0"] != "" || !plain.relinkUnconfirmed["demo-1.0-0"] {
		t.Errorf("a link after an unlink: %+v, want withheld and counted", plain)
	}
}

// TestALinkThatMayRestateIsWithheld: conda writes a `+` line for a dist its state lacks, and a
// dist whose last line is a `+` line is in that state unless construct_states dropped it, so
// conda's `+` line for such a dist restates it whatever came between: libmamba revisions after
// an empty revision, which write only their own lines, or a revision with two lines about the
// dist, which construct_states applies in a Python set's order.
func TestALinkThatMayRestateIsWithheld(t *testing.T) {
	conda := func(cmd string) string {
		return "==> 2026-12-01 10:00:00 <==\n# cmd: /bin/conda " + cmd + "\n# conda version: 26.11.0\n"
	}
	mamba := func(cmd string) string {
		return "==> 2026-12-01 10:00:00 <==\n# cmd: micromamba " + cmd + "\n# conda version: 3.8.0\n"
	}
	line := func(sign, name string) string { return sign + "conda-forge/linux-64::" + name + "-1.0-0\n" }
	for name, history := range map[string]string{
		"a libmamba revision after an empty one": mamba("create zlib bzip2") + line("+", "zlib") +
			line("+", "bzip2") + conda("install --force-reinstall other") + mamba("remove bzip2") +
			line("-", "bzip2") + conda("install xz") + line("+", "xz") + line("+", "zlib"),
		"a libmamba revision adding another dist": mamba("create zlib") + line("+", "zlib") +
			conda("install --force-reinstall zlib") + mamba("install other") + line("+", "other") +
			conda("remove other") + line("-", "other") + line("+", "xz") + line("+", "zlib"),
		"a libmamba reinstall": mamba("create zlib") + line("+", "zlib") + mamba("install --force-reinstall zlib") +
			line("-", "zlib") + line("+", "zlib") + conda("install xz") + line("+", "xz") + line("+", "zlib"),
	} {
		got := parseHistory([]byte(history))
		// xz's line is in conda's first revision after libmamba's or after an empty one, so it may
		// restate a package a tool that writes no history linked.
		if got.linkedBy["zlib-1.0-0"] != "" || !got.relinkUnconfirmed["zlib-1.0-0"] ||
			got.linkedBy["xz-1.0-0"] != "" || !got.relinkUnconfirmed["xz-1.0-0"] {
			t.Errorf("%s: %+v, want zlib and xz withheld and counted", name, got)
		}
	}
	// A second `+` line in the restating revision keeps the restatement.
	twice := parseHistory([]byte(mamba("create zlib") + line("+", "zlib") + conda("install --force-reinstall zlib") +
		conda("install xz") + line("+", "zlib") + line("+", "zlib") + line("+", "xz")))
	if twice.linkedBy["zlib-1.0-0"] != "" || !twice.lineAmbiguous["zlib-1.0-0"] {
		t.Errorf("a repeated line: %+v, want zlib withheld and counted", twice)
	}
}

// TestTheFirstCondaRevisionEstablishesNoTool: conda's first revision in a history, or its first
// after a revision with no package line, with only libmamba revisions before it, has a `+` line
// for every package the environment holds, so it establishes no tool, a create included, as
// `conda create` into a directory with records and no history keeps them and writes a `+` line for
// each.
func TestTheFirstCondaRevisionEstablishesNoTool(t *testing.T) {
	revision := func(cmd, version string) string {
		return "==> 2026-12-01 10:00:00 <==\n# cmd: " + cmd + "\n# conda version: " + version + "\n"
	}
	line := "+conda-forge/osx-arm64::demo-1.0-0\n"
	for name, testCase := range map[string]struct {
		history string
		want    string
	}{
		"create":                {revision("/opt/conda/bin/conda create -n env demo", "26.11.0") + line, ""},
		"env create":            {revision("/opt/conda/bin/conda env create -f env.yml", "26.11.0") + line, ""},
		"mamba 1 create":        {revision("/opt/mambaforge/bin/mamba create -n env demo", "1.5.12") + line, ""},
		"install":               {revision("/opt/conda/bin/conda install demo", "26.11.0") + line, ""},
		"an option first":       {revision("/opt/conda/bin/conda --no-plugins create -n env demo", "26.11.0") + line, ""},
		"env update":            {revision("/opt/conda/bin/conda env update -f env.yml", "26.11.0") + line, ""},
		"create as an argument": {revision("/opt/conda/bin/conda install create", "26.11.0") + line, ""},
		"a longer program":      {revision("/opt/conda create x/conda install demo", "26.11.0") + line, ""},
		"after libmamba": {revision("micromamba create -n env zlib", "3.8.0") + "+conda-forge/osx-arm64::zlib-1.0-0\n" +
			revision("/opt/conda/bin/conda install demo", "26.11.0") + line, ""},
		"after an empty revision": {revision("/opt/conda/bin/conda create -n env zlib", "26.11.0") +
			"+conda-forge/osx-arm64::zlib-1.0-0\n" + revision("/opt/conda/bin/conda install --force-reinstall zlib", "26.11.0") +
			revision("/opt/conda/bin/conda install demo", "26.11.0") + line, ""},
		// conda's History class writes a difference against the prefix, never its own transaction,
		// so no conda revision establishes a tool, see historyClassRevision.
		"a later install": {revision("/opt/conda/bin/conda create -n env zlib", "26.11.0") +
			"+conda-forge/osx-arm64::zlib-1.0-0\n" + revision("/opt/conda/bin/conda install demo", "26.11.0") + line,
			""},
		"a later micromamba install": {revision("/opt/conda/bin/conda create -n env zlib", "26.11.0") +
			"+conda-forge/osx-arm64::zlib-1.0-0\n" + revision("micromamba install demo", "3.8.0") + line,
			linkedByMamba},
	} {
		got := parseHistory([]byte(testCase.history))
		if got.linkedBy["demo-1.0-0"] != testCase.want || got.relinkUnconfirmed["demo-1.0-0"] != (testCase.want == "") {
			t.Errorf("%s: linked by %q, relink unconfirmed %v, want %q", name, got.linkedBy["demo-1.0-0"],
				got.relinkUnconfirmed["demo-1.0-0"], testCase.want)
		}
	}
	// A revision with no command establishes no tool, so nothing is counted.
	if got := parseHistory([]byte("==> 2026-12-01 10:00:00 <==\n# conda version: 26.11.0\n" + line)); got.linkedBy["demo-1.0-0"] != "" {
		t.Errorf("no command: %+v, want no tool", got)
	}
}

// TestTwoLinesAboutADistInOneRevisionAreWithheld: History.parse keeps a revision's lines in a set,
// so a revision with two lines about one dist, such as the `-` and `+` conda writes when it spells
// a libmamba line's channel URL as its canonical name, does not establish who linked it, and the
// dist is counted.
func TestTwoLinesAboutADistInOneRevisionAreWithheld(t *testing.T) {
	history := "==> 2026-12-05 10:00:00 <==\n# cmd: micromamba create -n ml -c conda-forge libblas\n" +
		"# conda version: 3.8.0\n+https://conda.anaconda.org/conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n" +
		"==> 2026-12-06 10:00:00 <==\n# cmd: /Users/alice/miniforge3/bin/conda install xz\n# conda version: 26.11.0\n" +
		"-https://conda.anaconda.org/conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n" +
		"+conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n+conda-forge/osx-arm64::xz-5.6.0-0\n"
	got := parseHistory([]byte(history))
	if got.linkedBy["libblas-3.9.0-26_osxarm64_openblas"] != "" ||
		!got.lineAmbiguous["libblas-3.9.0-26_osxarm64_openblas"] || got.linkedBy["xz-5.6.0-0"] != "" {
		t.Errorf("a channel spelling change: %+v, want libblas withheld and counted, xz withheld", got)
	}
	// The same pair in the other order leaves a `-` line last, which is counted too.
	reversed := parseHistory([]byte(strings.Replace(history,
		"-https://conda.anaconda.org/conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n+conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n",
		"+conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n-https://conda.anaconda.org/conda-forge/osx-arm64::libblas-3.9.0-26_osxarm64_openblas\n", 1)))
	if reversed.linkedBy["libblas-3.9.0-26_osxarm64_openblas"] != "" ||
		!reversed.lineAmbiguous["libblas-3.9.0-26_osxarm64_openblas"] {
		t.Errorf("the pair reversed: %+v, want libblas withheld and counted", reversed)
	}
}

// TestAChannelURLCondaMayNotReadIsUndecided: conda builds a channel from any URL its has_scheme
// reads, a file URL included, so a bad port or bracket in a file URL, a port with an empty host,
// which _read_channel_configuration refuses, and a path whose escapes percent_decode cannot decode
// leave the record undecided, in a channel, a schannel or the url a missing channel is derived
// from. Escapes that decode are only dropped.
func TestAChannelURLCondaMayNotReadIsUndecided(t *testing.T) {
	for _, channel := range []string{`"file://host:65536/conda-forge"`, `"file://[bad/conda-forge"`,
		`"file://:80/conda-forge"`, `"https://:80/conda-forge"`, `"https://:0/conda-forge"`,
		`"file:////host:99999/conda-forge"`, `"file:\\\\host:99999\\conda-forge"`,
		`"https://example.com/%FF/linux-64"`, `"https://example.com/%ed%a0%80/x"`,
		`"https://example.com/caf\u00e9%41/x"`, `"https://example.com/x/%c3"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %s: %+v, want listed undecided with no channel", channel, got)
		}
		got = parseRecord(opensslFile, []byte(record(map[string]string{"channel": "", "schannel": channel})))
		if outcomeOf(got) != outcomeUndecided {
			t.Errorf("schannel %s: %+v, want undecided", channel, got)
		}
	}
	for _, channel := range []string{`"https://example.com/%41/x"`, `"https://example.com/%zz/x"`,
		`"https://example.com/x?q=%FF"`, `"https://example.com/caf\u00e9/x"`, `"file://host/conda-forge"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != recordListed || got.droppedValues == 0 {
			t.Errorf("channel %s: %+v, want listed decided with the channel dropped", channel, got)
		}
	}
	derived := parseRecord(opensslFile, []byte(record(map[string]string{"channel": "",
		"url": `"https://repo.example/conda-forge/osx-arm64/openssl%FF-3.4.0-h39f12f2_0.conda"`})))
	if outcomeOf(derived) != outcomeUndecided || !derived.channelMissing {
		t.Errorf("url a missing channel is derived from: %+v, want undecided", derived)
	}
}

// TestAChannelPortCondaCannotReadIsUndecided: conda reads a channel URL's port with CPython's
// ParseResult.port, which raises for a port that is not digits or is over 65535, so such a
// channel, schannel, or url a missing channel is derived from leaves the record undecided, while
// a port CPython reads and this table does not report, such as 0 or 08080, is only dropped.
func TestAChannelPortCondaCannotReadIsUndecided(t *testing.T) {
	for _, channel := range []string{`"https://repo.example:65536/conda-forge"`, `"https://repo.example:8a/x"`,
		`"https://u@repo.example:99999999/x"`, `"https://[::1]:80/x"`, `"s3://bucket:x/y"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %s: %+v, want listed undecided with no channel", channel, got)
		}
		got = parseRecord(opensslFile, []byte(record(map[string]string{"channel": "", "schannel": channel})))
		if outcomeOf(got) != outcomeUndecided {
			t.Errorf("schannel %s: %+v, want undecided", channel, got)
		}
	}
	for _, channel := range []string{`"https://repo.example:0/x"`, `"https://repo.example:08080/x"`,
		`"https://repo.example:/x"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != recordListed || got.droppedValues == 0 {
			t.Errorf("channel %s: %+v, want listed decided with the channel dropped", channel, got)
		}
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"https://repo.example:8443/conda-forge"`}))); outcomeOf(got) != recordListed ||
		got.entry.Channel != "https://repo.example:8443/conda-forge" {
		t.Errorf("port 8443: %+v, want reported", got)
	}
	derived := parseRecord(opensslFile, []byte(record(map[string]string{"channel": "",
		"url": `"https://repo.example:65536/conda-forge/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`})))
	if outcomeOf(derived) != outcomeUndecided || !derived.channelMissing {
		t.Errorf("url a missing channel is derived from: %+v, want undecided", derived)
	}
	stated := parseRecord(opensslFile, []byte(record(map[string]string{
		"url": `"https://repo.example:65536/conda-forge/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`})))
	if outcomeOf(stated) != recordListed {
		t.Errorf("url with a stated channel: %+v, want decided", stated)
	}
}

// TestOnlyADistWithOneLineInTheHistoryIsAttributed: a dist with any other line in the history,
// such as a `+` and a `-` line in one earlier revision, which construct_states applies in a Python
// set's order and so may leave out of the state conda's next revision diffs against, is withheld
// and counted as an unconfirmed relink, and a dist with one line is attributed.
func TestOnlyADistWithOneLineInTheHistoryIsAttributed(t *testing.T) {
	history := "==> 2026-01-01 00:00:00 <==\n# cmd: /opt/conda/bin/conda create -n env other\n" +
		"# conda version: 26.11.0\n+conda-forge/linux-64::other-1.0-0\n" +
		"==> 2026-01-02 00:00:00 <==\n# cmd: micromamba install demo\n# conda version: 3.8.0\n" +
		"+conda-forge::demo-1.0-0\n-conda-forge::demo-1.0-0\n" +
		"==> 2026-01-03 00:00:00 <==\n# cmd: micromamba install other2\n# conda version: 3.8.0\n" +
		"+conda-forge/linux-64::demo-1.0-0\n+conda-forge/linux-64::other2-1.0-0\n"
	got := parseHistory([]byte(history))
	if got.linkedBy["demo-1.0-0"] != "" || !got.relinkUnconfirmed["demo-1.0-0"] || got.lineAmbiguous["demo-1.0-0"] {
		t.Errorf("demo after a + and - revision: %+v, want withheld and counted as unconfirmed", got)
	}
	if got.linkedBy["other2-1.0-0"] != linkedByMamba || got.relinkUnconfirmed["other2-1.0-0"] {
		t.Errorf("other2 with one line: %+v, want mamba", got)
	}
}

// condaCreated is a revision conda wrote creating an environment with a package no test asks
// about, so the revision after it is not conda's first, which establishes no tool.
const condaCreated = "==> 2026-01-01 00:00:00 <==\n# cmd: /bin/conda create -n env base0\n" +
	"# conda version: 26.11.0\n+conda-forge/noarch::base0-1.0-0\n"

// TestAChannelFormUrlsplitOrAPathMayRefuseIsUndecided: urlsplit refuses a bracket anywhere in the
// netloc and removes tabs and line ends before it splits, _checknetloc refuses a non-ASCII netloc
// NFKC normalization gives a delimiter, and a value has_scheme does not read as a URL can still
// reach Channel.from_url or urlsplit, so each such channel, schannel or url a missing channel is
// derived from leaves the record undecided. A value with no scheme is decided only as a plain name
// or a local path localChannel accepts, so any other, such as `/t/tok:99999/a`, which path_to_url
// and split_anaconda_token read with a port and no host, is undecided too. A plain name and a local
// path stay decided, and an ASCII port stays reported.
func TestAChannelFormUrlsplitOrAPathMayRefuseIsUndecided(t *testing.T) {
	for _, channel := range []string{`"https://user[1@example.com/conda-forge"`,
		`"https://example.com/conda-forge/%F\nF"`, `"https://repo.example\uff1a443/conda-forge"`,
		`"example.com:65536/foo.conda"`, `"repo/%FF.conda"`, `"HTTPS://[x]/conda-forge"`, `"./%FF"`,
		`"//server/share/%FF"`, `"conda-forg\u00e9"`,
		// split_anaconda_token joins what follows the token to the host before urlparse reads it.
		`"https://example.com/t/tok:65536/conda-forge"`, `"https://example.com/t/tok[a]/conda-forge"`,
		`"https://example.com/t/tok:abc/conda-forge"`, `"https:///t/tok:80/conda-forge"`,
		// A tab or line end after a token at host t is removed by urlparse after split_anaconda_token
		// joins what follows the token to `http:/`, which then reads as `http://`.
		`"http://t/tok\n/[bad"`, `"http://t/tok\n/foo:65536/linux-64"`, `"http://t/tok\r/:80/a/linux-64"`,
		`"http://t/tok\t/[bad"`,
		// A package or repodata extension makes the query and fragment part of the file name.
		`"https://example.com/conda-forge?x=%FF.conda"`, `"https://example.com/conda-forge#%FF.json"`,
		// conda looks for the extension after it strips trailing slashes and line ends, and takes
		// the file name from the second slash of `://` when the URL has no other.
		`"https://example.com/conda-forge?x=%FF.conda/"`, `"https://example.com/a/b?q=%FF.json/"`,
		`"https://example.com/linux-64?x=%FF.conda\n"`, `"https://example.com%FF.conda"`,
		// conda looks for the extension after it removes a trailing known subdir.
		`"https://example.com%FF.conda/linux-64"`, `"https://user%FF@example.com.json/NOARCH/"`,
		`"https://example.com/t/tok%FF.conda/linux-64"`,
		// split_platform's urlparse and geturl drop an empty `;`, `?` or `#`, which is not modeled.
		`"https://example.com%FF.conda/linux-64?"`, `"https://example.com%FF.conda/linux-64#"`,
		`"https://example.com%FF.conda/linux-64;"`, `"https://example.com%FF.conda/linux-64/?"`,
		`"https://example.com/conda-forge/linux-64?x=%FF.conda#"`,
		`"https://example.com/conda-forge/linux-64/foo.conda?x=%FF.conda#"`,
		`"https://example.com/conda-forge/Linux-64;p?q#f"`,
		// is_path reads a drive letter only with a separator after its colon.
		`"C:65536/foo.conda"`, `"a:b.conda"`,
		// path_to_url and split_anaconda_token can leave a port with no host.
		`"/t/tok:99999/a?b"`, `"/t/tok:80/a?b"`, `"///t/tok:99999/a"`, `"/t\\tok:80\\a"`, `"../t/tok:99999/a"`,
		// Any other value with no scheme that is neither a plain name nor a local path.
		`"//server/share"`, `"\\\\fileserver.corp\\share"`, `"file:conda-forge"`, `"1:/evil"`,
		`"C:conda-bld"`, `"C:\\Users\\alice\\conda-bld"`, `"/home/alice/bld#x"`, `".local"`,
		`"corp..mirror"`, `"corp/x.condarc/main"`, `"corp/openssl-3.4.0-0.conda"`,
		`"corp/OPENSSL-3.4.0-0.TAR.BZ2"`, `"corp/pkg-1.0-0.Tar.Bz2/main"`, `"..local/sub"`, `"..local"`,
		`"./local"`, `"~local"`, `"/a://b"`, `"mychan/linux-64/repodata.json"`, `"./x"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %s: %+v, want listed undecided with no channel", channel, got)
		}
		got = parseRecord(opensslFile, []byte(record(map[string]string{"channel": "", "schannel": channel})))
		if outcomeOf(got) != outcomeUndecided {
			t.Errorf("schannel %s: %+v, want undecided", channel, got)
		}
	}
	for _, channel := range []string{`"https://example.com/x?q=%FF/"`, `"https://example.com%FF/linux-64"`,
		`"https://example.com%FF.conda/linux-64x"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != recordListed || got.droppedValues == 0 {
			t.Errorf("channel %s: %+v, want listed decided with the channel dropped", channel, got)
		}
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"https://repo.example:443/conda-forge"`}))); outcomeOf(got) != recordListed || got.entry.Channel != "https://repo.example:443/conda-forge" {
		t.Errorf("an ASCII port: %+v, want the channel reported", got)
	}
	for _, channel := range []string{`"conda-forge/"`, `"corp//main"`, `"/home/alice/conda-bld"`,
		`"C:/Users/alice/conda-bld"`, `"file:///t/tok/a"`} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": channel})))
		if outcomeOf(got) != recordListed {
			t.Errorf("channel %s: %+v, want listed decided", channel, got)
		}
	}
	for _, members := range []map[string]string{
		{"channel": "null", "url": `"/t/tok:99999/a"`},
		{"subdir": "null", "url": `"/t/tok:80/a"`},
	} {
		got := parseRecord(opensslFile, []byte(record(members)))
		if outcomeOf(got) != outcomeUndecided {
			t.Errorf("url %s a missing value is derived from: %+v, want undecided", members["url"], got)
		}
	}
	derived := parseRecord(opensslFile, []byte(record(map[string]string{"channel": "",
		"url": `"https://repo.example\uff1a443/conda-forge/osx-arm64/openssl-3.4.0-h39f12f2_0.conda"`})))
	if outcomeOf(derived) != outcomeUndecided || !derived.channelMissing {
		t.Errorf("url a missing channel is derived from: %+v, want undecided", derived)
	}
	derived = parseRecord(opensslFile, []byte(record(map[string]string{"channel": "",
		"url": `"https://example.com%FF.conda/linux-64"`})))
	if outcomeOf(derived) != outcomeUndecided || !derived.channelMissing {
		t.Errorf("url whose subdir hides a file name a missing channel is derived from: %+v, want undecided", derived)
	}
	derived = parseRecord(opensslFile, []byte(record(map[string]string{"channel": "",
		"url": `"https://example.com/conda-forge?x=%FF.conda/"`})))
	if outcomeOf(derived) != outcomeUndecided || !derived.channelMissing {
		t.Errorf("url with a trailing slash a missing channel is derived from: %+v, want undecided", derived)
	}
}

// TestHasLinkScripts: a files list naming the package's own pre-link, post-link or pre-unlink
// script, in the macOS and Linux or the Windows form, any case, or with backslashes or escapes,
// gives 1, one naming none, another package's script or a post-unlink script gives 0, and no list,
// or a files object, gives no value. A match only under Unicode case folding, or a script named in
// a path with an empty, `.` or `..` segment, is withheld and counted.
func TestHasLinkScripts(t *testing.T) {
	for files, want := range map[string]string{
		`["bin/openssl", "bin/.openssl-post-link.sh"]`:                    "1",
		`["bin/.openssl-pre-link.sh"]`:                                    "1",
		`["bin/.openssl-pre-unlink.sh"]`:                                  "1",
		`["Scripts/.openssl-post-link.bat"]`:                              "1",
		`["Scripts\\.openssl-pre-unlink.bat"]`:                            "1",
		`["bin/.OpenSSL-Post-Link.SH"]`:                                   "1",
		`["bin/.openssl-post-link\u002esh"]`:                              "1",
		`["bin/openssl"]`:                                                 "0",
		`[]`:                                                              "0",
		`["bin/.libssl-post-link.sh"]`:                                    "0",
		`["bin/.openssl-post-unlink.sh"]`:                                 "0",
		`["lib/bin/.openssl-post-link.sh"]`:                               "0",
		`["bin/.openssl-post-link.bat", "Scripts/.openssl-post-link.sh"]`: "0",
		`{"bin/.openssl-post-link.sh": 1}`:                                "",
		``:                                                                "",
	} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"files": files})))
		if got.outcome != recordListed || got.entry.LinkScripts != want {
			t.Errorf("files %s: outcome %d, has_link_scripts %q, want listed with %q", files, got.outcome,
				got.entry.LinkScripts, want)
		}
	}
	// U+212A folds to k and U+017F to s under Unicode case folding, which a volume may or may not
	// apply, so a match only that way is withheld and counted, raw or escaped, unless another
	// item matches with ASCII case alone.
	for files, want := range map[string]string{
		`["bin/.openssl-post-lin\u212a.sh"]`:                              "",
		`["\u017fcripts/.openssl-post-link.bat"]`:                         "",
		"[\"bin/.openssl-pre-unlin\u212a.sh\"]":                           "",
		`["bin/.openssl-post-lin\u212a.sh", "bin/.OPENSSL-post-link.sh"]`: "1",
		// conda keeps the package's spelling, so these may be the script at another spelling.
		`["bin/./.openssl-post-link.sh"]`:                              "",
		`["bin//.openssl-post-link.sh"]`:                               "",
		`["lib/../bin/.openssl-post-link.sh"]`:                         "",
		`["./bin/.openssl-post-link.sh"]`:                              "",
		`["bin/.openssl-post-link.sh/."]`:                              "",
		`["Scripts\\.\\.openssl-post-link.bat"]`:                       "",
		`["bin\u002f.\u002f.openssl-pre-link.sh"]`:                     "",
		`["bin/./.openssl-post-link.sh", "bin/.openssl-post-link.sh"]`: "1",
		`["bin/./openssl", "lib/bin/.openssl-post-link.sh"]`:           "0",
	} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"files": files})))
		if got.outcome != recordListed || got.entry.LinkScripts != want || got.linkScriptsUndecided != (want == "") {
			t.Errorf("files %s: outcome %d, has_link_scripts %q, undecided %v, want listed with %q, undecided %v",
				files, got.outcome, got.entry.LinkScripts, got.linkScriptsUndecided, want, want == "")
		}
	}
	// An item with an escape is decoded whatever its length, so a long spelling of the script
	// is withheld too.
	long := `["Scripts` + strings.Repeat(`\\.`, 100) + `\\.openssl-post-link.bat"]`
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"files": long}))); got.outcome != recordListed ||
		got.entry.LinkScripts != "" || !got.linkScriptsUndecided {
		t.Errorf("long escaped files item: outcome %d, has_link_scripts %q, undecided %v, want listed, undecided",
			got.outcome, got.entry.LinkScripts, got.linkScriptsUndecided)
	}
	// publish reports only 0 or 1.
	for value, want := range map[string]string{"1": "1", "0": "0", "": "", "2": "", "true": ""} {
		entry := condaEntry{Name: "openssl", Version: "3.4.0", Build: "0", LinkScripts: value}
		if got := publish(row{Entry: entry})["has_link_scripts"]; got != want {
			t.Errorf("published %q as %q, want %q", value, got, want)
		}
	}
}

// TestADeepPlainChannelNameIsUndecided: conda resolves a plain channel name by looking up each
// shorter prefix in a recursive helper, one call for each `/` (_get_channel_for_name in
// conda/models/channel.py at 26.11.0), so a name with more segments than CPython's default
// recursion limit raises before `conda list` lists the environment. Such a channel, schannel or
// url a missing channel is derived from, short enough to be decoded, is undecided, while a name
// with up to 100 slashes, the bound parse.go sets, is decided as before.
func TestADeepPlainChannelNameIsUndecided(t *testing.T) {
	deep := `"` + strings.Repeat("a/", 1100) + `a"`
	if len(deep) > maxLocationLen {
		t.Fatalf("the deep name is %d bytes, over maxLocationLen, so it would not be decoded", len(deep))
	}
	for _, members := range []map[string]string{{"channel": deep}, {"channel": "", "schannel": deep},
		{"channel": "null", "url": deep}} {
		got := parseRecord(opensslFile, []byte(record(members)))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("members %.40v: %+v, want listed undecided with no channel", members, got)
		}
	}
	shallow := `"` + strings.Repeat("a/", 100) + `a"`
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": shallow}))); outcomeOf(got) != recordListed {
		t.Errorf("a name with 100 slashes: %+v, want listed decided", got)
	}
}

// TestAFileChannelWithBackslashesAndNoSchemeIsUndecided: Channel.from_value calls
// win_path_backout only for a value has_scheme reads as a URL (conda/models/channel.py at
// 26.11.0), so `file:\\host\channel`, which has no `://`, is not read as `file://host/channel`
// but reaches is_path and path_to_url, which this table does not model, and is undecided, as a
// channel, a schannel or a url a missing channel is derived from. A file URL with `://` keeps the
// backout.
func TestAFileChannelWithBackslashesAndNoSchemeIsUndecided(t *testing.T) {
	for _, channel := range []string{`"file:\\\\host\\channel"`, `"file:\\\\host\\\ud800"`, `"file:\\x"`} {
		for _, members := range []map[string]string{{"channel": channel},
			{"channel": "", "schannel": channel}, {"channel": "null", "url": channel}} {
			got := parseRecord(opensslFile, []byte(record(members)))
			if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
				t.Errorf("members %v: %+v, want listed undecided with no channel", members, got)
			}
		}
	}
	if got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"file:///home/alice/conda-bld"`}))); outcomeOf(got) != recordListed {
		t.Errorf("a file URL: %+v, want listed decided", got)
	}
}

// TestALoneSurrogateNameDoesNotMatchTheFileName: json.loads keeps a lone surrogate escape such as
// `\ud800` as that code point, which never equals a part of a UTF-8 file name, so conda ignores
// the record as malformed (PrefixData._load_single_record in conda/core/prefix_data.py at
// 26.11.0), whatever else it states. Go's decoder reads the escape as U+FFFD, which a file name
// can hold, so the record is ignored before that comparison, not unparsed or dropped.
func TestALoneSurrogateNameDoesNotMatchTheFileName(t *testing.T) {
	for _, test := range []struct{ file, key, value string }{
		{"foo�-1.0-0.json", "name", `"foo\ud800"`},
		{"foo-1.0�-0.json", "version", `"1.0\udc00"`},
		{"foo-1.0-0�.json", "build", `"0\ud800"`},
	} {
		for _, buildNumber := range []string{`"bad"`, `0`} {
			members := map[string]string{"name": `"foo"`, "version": `"1.0"`, "build": `"0"`,
				"build_number": buildNumber}
			members[test.key] = test.value
			if got := parseRecord(test.file, []byte(record(members))); got.outcome != recordIgnored {
				t.Errorf("%s with %s %s and build_number %s: outcome %v, want ignored", test.file,
					test.key, test.value, buildNumber, got.outcome)
			}
		}
	}
}

// TestANonUTF8FileNamePartIsUndecided: a record whose file name's name, version or build is not
// UTF-8 is decoded by os.scandir with the file system encoding, with surrogate escapes under
// UTF-8, so a record stating `foo\udc80` for `foo\x80` can match it and be loaded by conda
// (PrefixData._load_single_record in conda/core/prefix_data.py at 26.11.0). The record is
// undecided, not ignored, whatever it states, and one stating a value that is not a string is
// still ignored.
func TestANonUTF8FileNamePartIsUndecided(t *testing.T) {
	for _, test := range []struct{ file, key, value string }{
		{"foo\x80-1.0-0.json", "name", `"foo\udc80"`},
		{"foo\x80-1.0-0.json", "name", `"foo"`},
		{"foo-1.0\xff-0.json", "version", `"1.0\udcff"`},
		{"foo-1.0-0\x80.json", "build", `"0\udc80"`},
	} {
		for _, buildNumber := range []string{`"bad"`, `0`} {
			members := map[string]string{"name": `"foo"`, "version": `"1.0"`, "build": `"0"`,
				"build_number": buildNumber}
			members[test.key] = test.value
			if got := parseRecord(test.file, []byte(record(members))); got.outcome != recordUndecoded {
				t.Errorf("%q with %s %s and build_number %s: outcome %v, want undecided", test.file,
					test.key, test.value, buildNumber, got.outcome)
			}
		}
	}
	members := map[string]string{"name": `1`, "version": `"1.0"`, "build": `"0"`, "build_number": `0`}
	if got := parseRecord("foo\x80-1.0-0.json", []byte(record(members))); got.outcome != recordIgnored {
		t.Errorf("a name that is a number: outcome %v, want ignored", got.outcome)
	}
}

// TestANonUTF8FileNamePartDoesNotHideAMismatch: conda compares the whole (name, version, build)
// tuple with the file name's (PrefixData._load_single_record in conda/core/prefix_data.py at
// 26.11.0), so a record whose name part is not UTF-8 and whose version or build is not a string,
// or differs from an ASCII part, never matches under any file system encoding and is ignored, not
// undecided. A non-ASCII UTF-8 part beside it, which another file system encoding decodes as other
// characters, is not compared, and the record stays undecided.
func TestANonUTF8FileNamePartDoesNotHideAMismatch(t *testing.T) {
	for _, test := range []struct {
		file, key, value string
		want             recordOutcome
	}{
		{"foo\x80-1.0-0.json", "version", `1`, recordIgnored},
		{"foo\x80-1.0-0.json", "version", `"2.0"`, recordIgnored},
		{"foo\x80-1.0-0.json", "build", `null`, recordIgnored},
		{"foo\x80-1.0-0.json", "build", `"1"`, recordIgnored},
		{"foo-1.0-0\x80.json", "name", `"bar"`, recordIgnored},
		{"foo\x80-1.0-0.json", "version", `"1.0\ud800"`, recordIgnored},
		{"foo\x80-1.0\xc3\xa9-0.json", "version", `"1.0e"`, recordUndecoded},
	} {
		members := map[string]string{"name": `"foo\udc80"`, "version": `"1.0"`, "build": `"0"`,
			"build_number": `0`}
		members[test.key] = test.value
		if got := parseRecord(test.file, []byte(record(members))); got.outcome != test.want {
			t.Errorf("%q with %s %s: outcome %v, want %v", test.file, test.key, test.value,
				got.outcome, test.want)
		}
	}
}

// TestADeepURLOrLocalChannelIsUndecided: a URL or local channel under a configured
// migrated_custom_channels entry is resolved by _get_channel_for_name, one recursive call for each
// `/` of the name formed from its path (_read_channel_configuration in conda/models/channel.py at
// 26.11.0), so a local path, file URL, URL or file URL with backslashes with more than 100
// slashes is undecided, as a deep plain name is, while a shallow one is decided as before.
func TestADeepURLOrLocalChannelIsUndecided(t *testing.T) {
	deep := strings.Repeat("/a", 150)
	for _, channel := range []string{deep, "file:///a" + deep, "https://example.com" + deep,
		"file://example.com" + strings.ReplaceAll(deep, "/", `\\`)} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"` + channel + `"`})))
		if outcomeOf(got) != outcomeUndecided || got.entry.Channel != "" {
			t.Errorf("channel %.30q: %+v, want listed undecided with no channel", channel, got)
		}
	}
	for _, channel := range []string{"/opt/conda-bld", "file:///opt/conda-bld",
		"https://example.com/conda-forge"} {
		got := parseRecord(opensslFile, []byte(record(map[string]string{"channel": `"` + channel + `"`})))
		if outcomeOf(got) != recordListed {
			t.Errorf("channel %q: %+v, want listed decided", channel, got)
		}
	}
}
