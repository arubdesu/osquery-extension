package socpower

import (
	"context"
	"fmt"
	"strconv"

	"github.com/macadmins/osquery-extension/pkg/powermetrics"
	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
)

const defaultInterval = 3000

type powermetricsOutput struct {
	Processor struct {
		CPUPower      float64 `plist:"cpu_power"`
		GPUPower      float64 `plist:"gpu_power"`
		ANEPower      float64 `plist:"ane_power"`
		CombinedPower float64 `plist:"combined_power"`
	} `plist:"processor"`
	GPU struct {
		IdleRatio float64 `plist:"idle_ratio"`
	} `plist:"gpu"`
}

func SocPowerColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("cpu_power_mw"),
		table.TextColumn("gpu_power_mw"),
		table.TextColumn("ane_power_mw"),
		table.TextColumn("combined_power_mw"),
		table.TextColumn("gpu_active_ratio"),
		table.IntegerColumn("interval", table.AdditionalColumn()),
	}
}

func SocPowerGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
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
	gpuActiveRatio := 1.0 - result.GPU.IdleRatio

	return []map[string]string{{
		"cpu_power_mw":      fmt.Sprintf("%.2f", result.Processor.CPUPower),
		"gpu_power_mw":      fmt.Sprintf("%.2f", result.Processor.GPUPower),
		"ane_power_mw":      fmt.Sprintf("%.2f", result.Processor.ANEPower),
		"combined_power_mw": fmt.Sprintf("%.2f", result.Processor.CombinedPower),
		"gpu_active_ratio":  fmt.Sprintf("%.4f", gpuActiveRatio),
		"interval":          strconv.Itoa(interval),
	}}
}

func runPowermetrics(r utils.Runner, fs utils.FileSystem, interval int) (*powermetricsOutput, error) {
	var output powermetricsOutput
	samplers := []string{"cpu_power", "gpu_power", "ane_power"}
	ran, err := powermetrics.Run(r, fs, interval, samplers, &output)
	if err != nil || !ran {
		return nil, err
	}

	return &output, nil
}
