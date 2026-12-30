// Package tables_test calls each table as a program with no osquery does.
package tables_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
	bazel_modules "github.com/macadmins/osquery-extension/tables/bazel_modules"
	build_wrappers "github.com/macadmins/osquery-extension/tables/build_wrappers"
	conda_packages "github.com/macadmins/osquery-extension/tables/conda_packages"
	go_modules "github.com/macadmins/osquery-extension/tables/go_modules"
	home_toolchain_binaries "github.com/macadmins/osquery-extension/tables/home_toolchain_binaries"
	java_packages "github.com/macadmins/osquery-extension/tables/java_packages"
	java_runtimes "github.com/macadmins/osquery-extension/tables/java_runtimes"
	js_packages "github.com/macadmins/osquery-extension/tables/js_packages"
	mcp_servers "github.com/macadmins/osquery-extension/tables/mcp_servers"
	nix_packages "github.com/macadmins/osquery-extension/tables/nix_packages"
	php_packages "github.com/macadmins/osquery-extension/tables/php_packages"
	precommit_hooks "github.com/macadmins/osquery-extension/tables/precommit_hooks"
	python_project_packages "github.com/macadmins/osquery-extension/tables/python_project_packages"
	ruby_packages "github.com/macadmins/osquery-extension/tables/ruby_packages"
	rust_packages "github.com/macadmins/osquery-extension/tables/rust_packages"
	swift_packages "github.com/macadmins/osquery-extension/tables/swift_packages"
	terraform_providers "github.com/macadmins/osquery-extension/tables/terraform_providers"
	"github.com/osquery/osquery-go/plugin/table"
)

// askedClient answers the accounts query with one account and records every other query.
type askedClient struct {
	*utils.MockOsqueryClient
	accounts, others *int
}

func (client askedClient) NewOsqueryClient() (utils.OsqueryClient, error) { return client, nil }

func (client askedClient) QueryRowsContext(ctx context.Context, query string) ([]map[string]string, error) {
	if query == fsscan.UsersQuery {
		*client.accounts++
	} else {
		*client.others++
	}
	return client.MockOsqueryClient.QueryRowsContext(ctx, query)
}

// TestEveryTableNeedsOnlyTheAccounts: each table called with a client that knows one account
// answers with no error, asks for the accounts, and asks nothing else.
func TestEveryTableNeedsOnlyTheAccounts(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, ".keep"), "")
	uid, uuid := testutil.Account()
	for name, generate := range map[string]func(context.Context, table.QueryContext,
		utils.OsqueryClienter) ([]map[string]string, error){
		"bazel_modules":           bazel_modules.BazelModulesGenerateWithClient,
		"build_wrappers":          build_wrappers.BuildWrappersGenerateWithClient,
		"conda_packages":          conda_packages.CondaPackagesGenerateWithClient,
		"go_modules":              go_modules.GoModulesGenerateWithClient,
		"home_toolchain_binaries": home_toolchain_binaries.HomeToolchainBinariesGenerateWithClient,
		"java_packages":           java_packages.JavaPackagesGenerateWithClient,
		"java_runtimes":           java_runtimes.JavaRuntimesGenerateWithClient,
		"js_packages":             js_packages.JSPackagesGenerateWithClient,
		"mcp_servers":             mcp_servers.MCPServersGenerateWithClient,
		"nix_packages":            nix_packages.NixPackagesGenerateWithClient,
		"php_packages":            php_packages.PHPPackagesGenerateWithClient,
		"precommit_hooks":         precommit_hooks.PrecommitHooksGenerateWithClient,
		"python_project_packages": python_project_packages.PythonProjectPackagesGenerateWithClient,
		"ruby_packages":           ruby_packages.RubyPackagesGenerateWithClient,
		"rust_packages":           rust_packages.RustPackagesGenerateWithClient,
		"swift_packages":          swift_packages.SwiftPackagesGenerateWithClient,
		"terraform_providers":     terraform_providers.TerraformProvidersGenerateWithClient,
	} {
		t.Run(name, func(t *testing.T) {
			var accounts, others int
			client := askedClient{MockOsqueryClient: &utils.MockOsqueryClient{
				Data: map[string][]map[string]string{fsscan.UsersQuery: {{"uid": uid, "uuid": uuid,
					"username": "alice", "directory": home, "shell": ""}}}},
				accounts: &accounts, others: &others}
			if _, err := generate(context.Background(), table.QueryContext{}, client); err != nil {
				t.Errorf("error = %v", err)
			}
			if accounts == 0 || others != 0 {
				t.Errorf("asked for the accounts %d times and %d other queries, want only the accounts",
					accounts, others)
			}
		})
	}
}
