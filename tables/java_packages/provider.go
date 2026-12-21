package java_packages

// The Windows file attributes and reparse tags providerEntry reads, written out rather than
// taken from golang.org/x/sys/windows so the rule is tested on every host. The tags are the
// winnt.h values Microsoft lists.
const (
	fileAttributeDirectory    = 0x10       // FILE_ATTRIBUTE_DIRECTORY
	fileAttributeReparsePoint = 0x400      // FILE_ATTRIBUTE_REPARSE_POINT
	reparseTagWOF             = 0x80000017 // IO_REPARSE_TAG_WOF
	reparseTagCloud           = 0x9000001A // IO_REPARSE_TAG_CLOUD
	reparseTagCloudMask       = 0x0000F000 // IO_REPARSE_TAG_CLOUD_MASK
)

// providerEntry reports whether a directory entry with the Windows attributes and reparse tag
// the listing gives is a file a storage provider placed: a reparse point without the directory
// attribute whose tag is IO_REPARSE_TAG_WOF, a file WOF compressed, or a Cloud Files tag,
// IO_REPARSE_TAG_CLOUD with any value in IO_REPARSE_TAG_CLOUD_MASK (IO_REPARSE_TAG_CLOUD_1 to
// IO_REPARSE_TAG_CLOUD_F). Any other tag is not, such as a WSL symbolic link
// (IO_REPARSE_TAG_LX_SYMLINK), FIFO or device, an app execution alias, or a file of another
// provider, such as ProjFS or an HSM.
func providerEntry(attributes, tag uint32) bool {
	if attributes&fileAttributeReparsePoint == 0 || attributes&fileAttributeDirectory != 0 {
		return false
	}
	return tag == reparseTagWOF || tag&^reparseTagCloudMask == reparseTagCloud
}
