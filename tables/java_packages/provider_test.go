package java_packages

import "testing"

// TestProviderEntryIsWOFOrCloudFiles: only a file with a WOF or Cloud Files reparse tag is a
// file a storage provider placed. A WSL symbolic link, which has no directory attribute, a WSL
// FIFO or device, an app execution alias, a ProjFS file, a junction, a provider's directory and
// an entry that is not a reparse point are not.
func TestProviderEntryIsWOFOrCloudFiles(t *testing.T) {
	const (
		file      = fileAttributeReparsePoint
		directory = fileAttributeReparsePoint | fileAttributeDirectory
	)
	for _, testCase := range []struct {
		name       string
		attributes uint32
		tag        uint32
		want       bool
	}{
		{"WOF-compressed file", file, 0x80000017, true},
		{"Cloud Files file", file, 0x9000001A, true},
		{"Cloud Files file with IO_REPARSE_TAG_CLOUD_1", file, 0x9000101A, true},
		{"Cloud Files file with IO_REPARSE_TAG_CLOUD_F", file, 0x9000F01A, true},
		{"WSL symbolic link", file, 0xA000001D, false},
		{"WSL FIFO", file, 0x80000024, false},
		{"WSL character device", file, 0x80000025, false},
		{"WSL block device", file, 0x80000026, false},
		{"app execution alias", file, 0x8000001B, false},
		{"ProjFS file", file, 0x9000001C, false},
		{"tag that differs from Cloud Files outside the mask", file, 0x9000101B, false},
		{"junction", directory, 0xA0000003, false},
		{"Cloud Files directory", directory, 0x9000001A, false},
		{"WOF tag without the reparse point attribute", 0, 0x80000017, false},
	} {
		if got := providerEntry(testCase.attributes, testCase.tag); got != testCase.want {
			t.Errorf("%s: providerEntry = %v, want %v", testCase.name, got, testCase.want)
		}
	}
}
