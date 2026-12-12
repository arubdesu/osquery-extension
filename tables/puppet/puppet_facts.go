package puppet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/osquery/osquery-go/plugin/table"
)

type puppetFacts struct {
	Name   string
	Values map[string]any
}

var puppetPath = map[string]string{
	"linux":   "/opt/puppetlabs/bin/puppet",
	"darwin":  "/opt/puppetlabs/bin/puppet",
	"windows": "C:\\\\Program Files\\Puppet Labs\\Puppet\\bin\\puppet.bat",
}

func PuppetFactsColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("node"),
		table.TextColumn("fact"),
		table.TextColumn("value"),
	}
}

func PuppetFactsGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	var results []map[string]string

	facts, err := getPuppetFactsFunc()
	if err != nil {
		return nil, err
	}

	for factName, factValue := range facts.Values {
		var value string

		switch factValue.(type) {
		case map[string]any, []any:
			// serialize it as json string if it is a map or a slice
			if jsonStr, err := json.Marshal(factValue); err != nil {
				return nil, fmt.Errorf("marshal to json string: %w", err)
			} else {
				value = string(jsonStr)
			}
		default:
			// else serialize it as string
			value = fmt.Sprintf("%v", factValue)
		}

		result := map[string]string{
			"node":  facts.Name,
			"fact":  factName,
			"value": value,
		}
		results = append(results, result)
	}

	return results, nil
}

var getPuppetFactsFunc = getPuppetFacts

func getPuppetFacts() (*puppetFacts, error) {
	// check if puppet command exists
	execPath, err := getPuppetExecPath()
	if err != nil {
		return nil, err
	}

	// execute command
	out, err := runPuppetFactsCmd(execPath)
	if err != nil {
		return nil, fmt.Errorf("calling puppet facts to get puppet facts: %w", err)
	}

	var facts puppetFacts
	if err := json.Unmarshal(out, &facts); err != nil {
		return nil, fmt.Errorf("unmarshal facts output: %w", err)
	}

	return &facts, nil
}

var runPuppetFactsCmd = func(execPath string) ([]byte, error) {
	cmd := exec.Command(execPath, "facts", "--render-as", "json")
	return cmd.Output()
}

func getPuppetExecPath() (string, error) {
	// if puppet command not in the path, try to use the predefined path
	if execPath, ok := puppetPath[runtime.GOOS]; ok {
		if _, err := os.Stat(execPath); !os.IsNotExist(err) {
			return execPath, nil
		}
	}

	// if user specified PUPPET_PATH env, try to use it
	if execPath := os.Getenv("PUPPET_PATH"); execPath != "" {
		return execPath, nil
	}

	// puppet command not found
	return "", errors.New("puppet command not found.")
}
