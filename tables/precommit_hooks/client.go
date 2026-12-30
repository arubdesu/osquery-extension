package precommit_hooks

import (
	"context"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
)

// PrecommitHooksGenerateWithClient is PrecommitHooksGenerate for a program that calls the table with no
// osquery: clienter gives the client that answers fsscan.UsersQuery. SQLite is not there to apply a
// constraint, so the rows can include ones queryContext does not ask for.
func PrecommitHooksGenerateWithClient(ctx context.Context, queryContext table.QueryContext,
	clienter utils.OsqueryClienter) ([]map[string]string, error) {
	return generate(ctx, queryContext, clienter)
}
