package thermalthrottling

import (
	"context"
	"fmt"
	"strconv"

	"github.com/macadmins/osquery-extension/pkg/powermetrics"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
)

const defaultInterval = 1000

type powermetricsOutput struct {
	ThermalPressure string `plist:"thermal_pressure"`
}

func ThermalPressureColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("thermal_pressure"),
		table.IntegerColumn("is_throttling"),
		table.IntegerColumn("interval", table.AdditionalColumn()),
	}
}

func ThermalPressureGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	r := utils.NewRunner()
	fs := utils.OSFileSystem{}
	return generateWithRunner(queryContext, r, fs)
}

func parseInterval(queryContext table.QueryContext) int {
	return powermetrics.ParseInterval(queryContext, defaultInterval)
}

func generateWithRunner(queryContext table.QueryContext, r utils.Runner, fs utils.FileSystem) ([]map[string]string, error) {
	interval := parseInterval(queryContext)
	result, err := runPowermetrics(r, fs, interval)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}
	if result == nil {
		return nil, nil
	}

	return buildOutput(result, interval), nil
}

func buildOutput(result *powermetricsOutput, interval int) []map[string]string {
	isThrottling := 0
	if result.ThermalPressure != "" && result.ThermalPressure != "Nominal" {
		isThrottling = 1
	}

	return []map[string]string{{
		"thermal_pressure": result.ThermalPressure,
		"is_throttling":    strconv.Itoa(isThrottling),
		"interval":         strconv.Itoa(interval),
	}}
}

func runPowermetrics(r utils.Runner, fs utils.FileSystem, interval int) (*powermetricsOutput, error) {
	var output powermetricsOutput
	ran, err := powermetrics.Run(r, fs, interval, []string{"thermal"}, &output)
	if err != nil || !ran {
		return nil, err
	}

	return &output, nil
}
