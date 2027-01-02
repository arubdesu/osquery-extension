package pendingappleupdates

import (
	"context"
	"fmt"
	"os"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
)

type softwareUpdatePlist struct {
	RecommendedUpdates []recommendedUpdate `plist:"RecommendedUpdates"`
}

type recommendedUpdate struct {
	DisplayName    string `plist:"Display Name"`
	DisplayVersion string `plist:"Display Version"`
	Identifier     string `plist:"Identifier"`
	ProductKey     string `plist:"Product Key"`
}

var softwareUpdatePlistPath = "/Library/Preferences/com.apple.SoftwareUpdate.plist"

func PendingAppleUpdatesColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("display_name"),
		table.TextColumn("display_version"),
		table.TextColumn("identifier"),
		table.TextColumn("product_key"),
	}
}

func PendingAppleUpdatesGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	fs := utils.OSFileSystem{}
	updatePlist, err := readSoftwareUpdatePlist(fs)
	if err != nil {
		return nil, err
	}
	if updatePlist == nil {
		return nil, nil
	}
	var results []map[string]string

	for _, update := range updatePlist.RecommendedUpdates {
		results = append(results, map[string]string{
			"display_name":    update.DisplayName,
			"display_version": update.DisplayVersion,
			"identifier":      update.Identifier,
			"product_key":     update.ProductKey,
		})
	}

	return results, nil
}

func readSoftwareUpdatePlist(fs utils.FileSystem) (*softwareUpdatePlist, error) {
	var updatePlist softwareUpdatePlist
	if _, err := fs.Stat(softwareUpdatePlistPath); err != nil {
		return nil, nil
	}
	data, err := os.ReadFile(softwareUpdatePlistPath)
	if err != nil {
		return &updatePlist, fmt.Errorf("open com.apple.SoftwareUpdate plist: %w", err)
	}

	if err := plist.Unmarshal(data, &updatePlist); err != nil {
		return &updatePlist, fmt.Errorf("decode com.apple.SoftwareUpdate plist: %w", err)
	}

	return &updatePlist, nil
}
