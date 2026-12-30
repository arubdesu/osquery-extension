// Package valuecheck decides whether a value read from a project file can be reported: it
// contains no known credential format (CredentialFree), and a fetch host is in a form the tool
// that reads it connects to as written (ValidHost, Locate). A value that fails is dropped and
// counted by the caller, never reported rewritten.
//
// The package is named for what every function checks, a value before it is reported, rather
// than for hosts alone, as CredentialFree runs on names, versions, references and every other
// reported value too.
//
// No table in this repository calls the package on the branch that adds it. The tables that
// report hosts and other values from project files switch from their own copies of this code on
// their own branches.
package valuecheck

import "github.com/macadmins/osquery-extension/pkg/redact"

// CredentialFree reports whether no value contains a known credential format. A table's grammars
// admit letters, digits and a few punctuation marks, which a token is made of, and a table never
// resolves a value, so the grammar alone does not keep a token out. The check uses only the
// formats ordinary names do not share (redact.ContainsDistinctiveToken).
func CredentialFree(values ...string) bool {
	for _, value := range values {
		if redact.ContainsDistinctiveToken(value) {
			return false
		}
	}
	return true
}
