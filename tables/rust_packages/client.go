package rust_packages

import (
	"context"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
)

// RustPackagesGenerateWithClient is RustPackagesGenerate for a program that calls the table with no
// osquery: clienter gives the client that answers fsscan.UsersQuery. SQLite is not there to apply a
// constraint, so the rows can include ones queryContext does not ask for.
func RustPackagesGenerateWithClient(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	return generate(ctx, queryContext, clienter)
}
