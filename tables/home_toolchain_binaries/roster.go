package home_toolchain_binaries

import (
	"context"
	"sort"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// projectscan gives the Homebrew prefix the accounts whose homes it listed. An account whose home
// was not inspected, because it is missing, a link or not declared, or because the account cannot
// log in, can own entries in the prefix too, such as a service account that installed Homebrew,
// so the table keeps the roster projectscan reads and takes the other accounts from it.

// rosterRecorder is an OsqueryClienter whose clients keep the users table's rows in roster.
type rosterRecorder struct {
	utils.OsqueryClienter
	roster *[]map[string]string
}

func (recorder rosterRecorder) NewOsqueryClient() (utils.OsqueryClient, error) {
	client, err := recorder.OsqueryClienter.NewOsqueryClient()
	if err != nil {
		return nil, err
	}
	return recordingClient{client, recorder.roster}, nil
}

type recordingClient struct {
	utils.OsqueryClient
	roster *[]map[string]string
}

func (client recordingClient) QueryRowsContext(ctx context.Context,
	query string) ([]map[string]string, error) {
	rows, err := client.OsqueryClient.QueryRowsContext(ctx, query)
	if err == nil && query == fsscan.UsersQuery {
		*client.roster = rows
	}
	return rows, err
}

// rosterAccounts returns the requested accounts of the roster by uid and name, without homes. An
// account with no name is left out, as a row would not say whose it is. The uid is the identity on
// macOS and Linux, and Windows has no prefix.
func (query *queryState) rosterAccounts() []fsscan.UserHome {
	var accounts []fsscan.UserHome
	for _, listed := range query.roster {
		name, uid := listed["username"], listed["uid"]
		if _, requested := query.users[name]; name == "" || query.users != nil && !requested {
			continue
		}
		accounts = append(accounts, fsscan.UserHome{Name: name, UID: uid, ID: uid})
	}
	sort.SliceStable(accounts, func(i, j int) bool {
		if accounts[i].ID != accounts[j].ID {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].Name < accounts[j].Name
	})
	return accounts
}
