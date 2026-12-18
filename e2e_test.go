//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/apache/thrift/lib/go/thrift"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	osquery "github.com/osquery/osquery-go"
	gen "github.com/osquery/osquery-go/gen/osquery"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/osquery/osquery-go/transport"
)

// This file runs the extension the way osqueryd does, minus osqueryd. osquery-go has no SQL
// engine: ExtensionManagerClient.Query sends the SQL to osqueryd's manager over Thrift, and the
// planner that turns a WHERE clause into constraints is osquery's SQLite virtual table code
// (osquery/sql/virtual_table.cpp), so no in-process path runs SQL. What the test runs instead
// is everything on the extension's side of the socket:
//
//   - a fake osquery manager serving osquery's Thrift ExtensionManager service on a Unix
//     socket, which accepts the registration and answers the users query the tables send back
//     to osquery,
//   - the extension server main builds, with the same tables from tablePlugins and the same
//     buffered transport, registering with that manager over Thrift,
//   - a Thrift client on the extension's own socket sending the generate request osquery sends,
//     a context in the JSON form TablePlugin::setRequestFromContext and
//     ConstraintList::serialize in osquery/core/tables.cpp write, with an entry per column as
//     xFilter in virtual_table.cpp fills it.
//
// What it cannot check is SQLite's side: whether osquery's planner passes a WHERE constraint
// to the extension at all, a filter osquery applies after the rows return (warning = ''), and
// a join (the uid join against users). The registration routes are the input the planner uses
// for the first, and the test asserts them.

// osqueryEquals is SQLITE_INDEX_CONSTRAINT_EQ, the op osquery sends for "=".
const osqueryEquals = 2

// fakeManager is the osqueryd side of the extension socket.
type fakeManager struct {
	users []map[string]string

	mu         sync.Mutex
	registered gen.ExtensionRegistry
	queries    []string
}

func (m *fakeManager) Ping(context.Context) (*gen.ExtensionStatus, error) {
	return &gen.ExtensionStatus{Code: 0, Message: "OK"}, nil
}

func (m *fakeManager) Call(context.Context, string, string, gen.ExtensionPluginRequest) (*gen.ExtensionResponse, error) {
	return nil, errors.New("the fake manager routes no calls")
}

func (m *fakeManager) Shutdown(context.Context) error { return nil }

func (m *fakeManager) Extensions(context.Context) (gen.InternalExtensionList, error) {
	return gen.InternalExtensionList{}, nil
}

func (m *fakeManager) Options(context.Context) (gen.InternalOptionList, error) {
	return gen.InternalOptionList{}, nil
}

func (m *fakeManager) RegisterExtension(_ context.Context, _ *gen.InternalExtensionInfo, registry gen.ExtensionRegistry) (*gen.ExtensionStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.registered = registry
	return &gen.ExtensionStatus{Code: 0, Message: "OK", UUID: 1}, nil
}

func (m *fakeManager) DeregisterExtension(context.Context, gen.ExtensionRouteUUID) (*gen.ExtensionStatus, error) {
	return &gen.ExtensionStatus{Code: 0, Message: "OK"}, nil
}

// Query answers the users query the account roster sends, and fails any other, as osquery would
// fail a table this fake does not have.
func (m *fakeManager) Query(_ context.Context, sql string) (*gen.ExtensionResponse, error) {
	m.mu.Lock()
	m.queries = append(m.queries, sql)
	m.mu.Unlock()
	if sql != fsscan.UsersQuery {
		return &gen.ExtensionResponse{Status: &gen.ExtensionStatus{Code: 1, Message: "no such table in the fake manager"}}, nil
	}
	return &gen.ExtensionResponse{Status: &gen.ExtensionStatus{Code: 0, Message: "OK"}, Response: m.users}, nil
}

func (m *fakeManager) GetQueryColumns(context.Context, string) (*gen.ExtensionResponse, error) {
	return nil, errors.New("not served by the fake manager")
}

// osqueryContext builds the generate request's context the way osquery serializes it: an entry
// for every column, sorted by name as osquery's std::map holds them, with the column's type as
// its affinity and an empty list unless the query constrains it, then colsUsed.
func osqueryContext(t *testing.T, columns []table.ColumnDefinition, equalities map[string][]string) string {
	t.Helper()
	type constraint struct {
		Op   int    `json:"op"`
		Expr string `json:"expr"`
	}
	type constraintList struct {
		Name     string       `json:"name"`
		List     []constraint `json:"list"`
		Affinity string       `json:"affinity"`
	}
	var lists []constraintList
	var used []string
	for _, column := range columns {
		list := constraintList{Name: column.Name, List: []constraint{}, Affinity: string(column.Type)}
		for _, value := range equalities[column.Name] {
			list.List = append(list.List, constraint{Op: osqueryEquals, Expr: value})
		}
		lists = append(lists, list)
		used = append(used, column.Name)
	}
	sort.Slice(lists, func(i, j int) bool { return lists[i].Name < lists[j].Name })
	sort.Strings(used)
	encoded, err := json.Marshal(map[string]any{"constraints": lists, "colsUsed": used})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// extensionUnderTest is a running extension and a Thrift client on its socket.
type extensionUnderTest struct {
	manager *fakeManager
	plugins map[string]*table.Plugin
	client  *gen.ExtensionClient
}

// startExtension serves the fake manager, starts the extension with tablePlugins' tables
// registered against it, and connects a client to the extension's socket.
func startExtension(t *testing.T, users []map[string]string) *extensionUnderTest {
	t.Helper()
	// A Unix socket path is limited to 104 bytes on macOS and 108 on Linux, which t.TempDir's
	// test-named path, or os.MkdirTemp under a long TMPDIR or Bazel TEST_TMPDIR, can exceed. The
	// sockets go in a directory of their own under /tmp, and the fixtures stay under t.TempDir.
	socketDir, err := os.MkdirTemp("/tmp", "oqe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "osquery.em")
	// The extension listens on socketPath plus "." and its UUID, which the fake manager sets to 1.
	if extensionSocket := socketPath + ".1"; len(extensionSocket) >= 104 {
		t.Skipf("socket path %s is %d bytes, past the 103 a Unix socket path can hold on macOS", extensionSocket, len(extensionSocket))
	}

	manager := &fakeManager{users: users}
	managerSocket, err := transport.OpenServer(socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	managerServer := thrift.NewTSimpleServer4(gen.NewExtensionManagerProcessor(manager), managerSocket,
		thrift.NewTTransportFactory(), thrift.NewTBinaryProtocolFactoryConf(nil))
	// Serve sets the log context, but Listen and AcceptLoop leave it nil, and thrift v0.24's
	// TSimpleServer dereferences it to log any connection error other than EOF.
	managerServer.SetLogContext(context.Background())
	if err := managerServer.Listen(); err != nil {
		t.Fatal(err)
	}
	managerDone := make(chan struct{})
	go func() {
		defer close(managerDone)
		_ = managerServer.AcceptLoop()
	}()
	t.Cleanup(func() {
		_ = managerServer.Stop()
		waitForServer(t, "fake manager", managerDone)
	})

	extension, err := osquery.NewExtensionManagerServer("macadmins_extension", socketPath,
		osquery.ServerTimeout(10*time.Second),
		osquery.WithTransportFactory(thrift.NewTBufferedTransportFactory(16*1024)))
	if err != nil {
		t.Fatal(err)
	}
	plugins := map[string]*table.Plugin{}
	for _, plugin := range tablePlugins(runtime.GOOS, socketPath, nil) {
		plugins[plugin.Name()] = plugin
		extension.RegisterPlugin(plugin)
	}
	extensionDone := make(chan struct{})
	go func() {
		defer close(extensionDone)
		_ = extension.Start()
	}()
	// Shutdown stops the extension's server in a goroutine of its own, and Start returns once
	// that server's accept loop ends. The cleanups run in reverse, so both servers have exited
	// before socketDir is removed.
	t.Cleanup(func() {
		_ = extension.Shutdown(context.Background())
		waitForServer(t, "extension", extensionDone)
	})

	clientSocket, err := transport.Open(socketPath+".1", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientSocket.Close() })
	client := gen.NewExtensionClientFactory(clientSocket, thrift.NewTBinaryProtocolFactoryConf(nil))
	return &extensionUnderTest{manager: manager, plugins: plugins, client: client}
}

// waitForServer waits for a server goroutine to return, failing the test after 10 seconds.
func waitForServer(t *testing.T, name string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Errorf("the %s server did not exit within 10 seconds of being stopped", name)
	}
}

// generate sends the request osquery sends for SELECT * FROM name with the given equalities.
func (e *extensionUnderTest) generate(t *testing.T, name string, equalities map[string][]string) []map[string]string {
	t.Helper()
	plugin, ok := e.plugins[name]
	if !ok {
		t.Fatalf("%s is not registered", name)
	}
	request := gen.ExtensionPluginRequest{
		"action":  "generate",
		"context": osqueryContext(t, plugin.Spec().Columns, equalities),
	}
	response, err := e.client.Call(context.Background(), "table", name, request)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if response.Status.Code != 0 {
		t.Fatalf("%s: status %d: %s", name, response.Status.Code, response.Status.Message)
	}
	return response.Response
}

// TestEndToEndThroughTheExtensionSocket stages two homes, registers the extension with the fake
// manager and queries mcp_servers and go_modules through the extension's socket.
func TestEndToEndThroughTheExtensionSocket(t *testing.T) {
	root := t.TempDir()
	alice, bob := filepath.Join(root, "alice"), filepath.Join(root, "bob")
	project := filepath.Join(alice, "code", "svc")
	testutil.WriteFile(t, filepath.Join(alice, ".cursor", "mcp.json"),
		`{"mcpServers":{"docs":{"command":"npx","args":["-y","docs-mcp@2.1.0"]}}}`)
	testutil.WriteFile(t, filepath.Join(alice, ".claude.json"), `{"projects":{`+strconv.Quote(project)+`:{}}}`)
	testutil.WriteFile(t, filepath.Join(project, "go.mod"),
		"module example.com/svc\n\ngo 1.25\n\nrequire github.com/direct/one v1.2.3\n")
	// One broken file, which must produce exactly one diagnostic row.
	brokenConfig := filepath.Join(bob, ".cursor", "mcp.json")
	testutil.WriteFile(t, brokenConfig, `{"mcpServers":`)

	uid, uuid := testutil.Account()
	var users []map[string]string
	for name, home := range map[string]string{"alice": alice, "bob": bob} {
		users = append(users, map[string]string{"uid": uid, "uuid": uuid, "username": name, "directory": home, "shell": "/bin/zsh"})
	}
	extension := startExtension(t, users)

	t.Run("registration declares user as an index column", func(t *testing.T) {
		extension.manager.mu.Lock()
		routes := extension.manager.registered["table"]["mcp_servers"]
		extension.manager.mu.Unlock()
		// osquery's ColumnOptions in osquery/core/tables.h: INDEX is 1 and OPTIMIZED is 8, so a
		// user column declared with both is routed as op "9". The value is written out rather
		// than read from the column definition, so dropping either option fails the test.
		const wantOptions = "9"
		found := false
		for _, route := range routes {
			if route["name"] == "user" {
				found = true
				if route["op"] != wantOptions {
					t.Errorf("user route op = %q, want %q (INDEX | OPTIMIZED)", route["op"], wantOptions)
				}
			}
		}
		if !found {
			t.Errorf("mcp_servers routes have no user column: %v", routes)
		}
	})

	t.Run("mcp_servers clean inventory and one diagnostic", func(t *testing.T) {
		rows := extension.generate(t, "mcp_servers", nil)
		// alice's one server and bob's one diagnostic, and no other row.
		if len(rows) != 2 {
			t.Errorf("mcp_servers returned %d rows, want 2: %v", len(rows), rows)
		}
		var servers, diagnostics []map[string]string
		for _, row := range rows {
			switch {
			case row["server_name"] != "":
				servers = append(servers, row)
			case row["source_path"] == brokenConfig:
				diagnostics = append(diagnostics, row)
			}
		}
		if len(servers) != 1 {
			t.Fatalf("server rows = %v, want alice's one server", servers)
		}
		server := servers[0]
		if server["user"] != "alice" || server["uid"] != uid || server["client"] == "" ||
			server["command_basename"] != "npx" || server["args_count"] != "2" ||
			server["scan_complete"] != "1" || server["warning"] != "" {
			t.Errorf("server row = %v", server)
		}
		if len(diagnostics) != 1 || diagnostics[0]["user"] != "bob" || diagnostics[0]["warning"] == "" ||
			diagnostics[0]["scan_complete"] != "0" {
			t.Errorf("diagnostic rows for the broken file = %v, want exactly one for bob", diagnostics)
		}
	})

	t.Run("a user constraint reaches the generator", func(t *testing.T) {
		rows := extension.generate(t, "mcp_servers", map[string][]string{"user": {"alice"}})
		if len(rows) == 0 {
			t.Fatal("no rows for user = 'alice'")
		}
		for _, row := range rows {
			if row["user"] != "alice" {
				t.Errorf("row for %q under user = 'alice': %v", row["user"], row)
			}
		}
	})

	t.Run("go_modules through the project scan", func(t *testing.T) {
		rows := extension.generate(t, "go_modules", map[string][]string{"user": {"alice"}})
		var modules []string
		for _, row := range rows {
			if row["module_path"] != "" {
				modules = append(modules, fmt.Sprintf("%s@%s %s %s %s", row["module_path"], row["version"],
					row["mod_relationship"], row["project_path"], row["scan_complete"]))
			}
		}
		want := fmt.Sprintf("github.com/direct/one@v1.2.3 direct %s 1", project)
		if len(modules) != 1 || modules[0] != want {
			t.Errorf("module rows = %q, want [%q]; all rows: %v", modules, want, rows)
		}
	})

	extension.manager.mu.Lock()
	defer extension.manager.mu.Unlock()
	for _, query := range extension.manager.queries {
		if query != fsscan.UsersQuery {
			t.Errorf("the tables sent osquery a query the fake does not serve: %q", query)
		}
	}
}
