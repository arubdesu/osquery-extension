package powermetrics

import (
	"errors"
	"os"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>thermal_pressure</key><string>Nominal</string></dict></plist>`

type testOutput struct {
	ThermalPressure string `plist:"thermal_pressure"`
}

type recordingRunner struct {
	name string
	args []string
}

func (recorder *recordingRunner) RunCmd(name string, arg ...string) ([]byte, error) {
	recorder.name = name
	recorder.args = arg
	return []byte(testPlist), nil
}

func (recorder *recordingRunner) RunCmdWithStdin(name string, stdin string, arg ...string) ([]byte, error) {
	return recorder.RunCmd(name, arg...)
}

func intervalContext(operator table.Operator, expression string) table.QueryContext {
	return table.QueryContext{Constraints: map[string]table.ConstraintList{
		"interval": {Constraints: []table.Constraint{{Operator: operator, Expression: expression}}},
	}}
}

func TestParseInterval(t *testing.T) {
	tests := []struct {
		name         string
		queryContext table.QueryContext
		expected     int
	}{
		{"no constraints", table.QueryContext{}, 1234},
		{"equals", intervalContext(table.OperatorEquals, "5000"), 5000},
		{"non-numeric", intervalContext(table.OperatorEquals, "bad"), 1234},
		{"greater than", intervalContext(table.OperatorGreaterThan, "5000"), 1234},
		{"like", intervalContext(table.OperatorLike, "5000"), 1234},
		{"other column only", table.QueryContext{Constraints: map[string]table.ConstraintList{
			"pid": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "5"}}},
		}}, 1234},
		{"last numeric equality wins", table.QueryContext{Constraints: map[string]table.ConstraintList{
			"interval": {Constraints: []table.Constraint{
				{Operator: table.OperatorEquals, Expression: "10"},
				{Operator: table.OperatorEquals, Expression: "bad"},
				{Operator: table.OperatorEquals, Expression: "20"},
			}},
		}}, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, ParseInterval(tt.queryContext, 1234))
		})
	}
}

func TestRunMissingBinary(t *testing.T) {
	recorder := &recordingRunner{}
	var output testOutput
	ran, err := Run(utils.Runner{Runner: recorder}, utils.MockFileSystem{FileExists: false}, 1000,
		[]string{"thermal"}, &output)
	require.NoError(t, err)
	assert.False(t, ran)
	assert.Empty(t, recorder.name)
	assert.Equal(t, testOutput{}, output)
}

func TestRunStatError(t *testing.T) {
	recorder := &recordingRunner{}
	statErr := errors.New("stat failed")
	ran, err := Run(utils.Runner{Runner: recorder}, utils.MockFileSystem{Err: statErr}, 1000,
		[]string{"thermal"}, &testOutput{})
	assert.ErrorIs(t, err, statErr)
	assert.False(t, ran)
	assert.Empty(t, recorder.name)
}

func TestRunStatPermissionError(t *testing.T) {
	ran, err := Run(utils.Runner{Runner: &recordingRunner{}},
		utils.MockFileSystem{Err: os.ErrPermission}, 1000, []string{"thermal"}, &testOutput{})
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.False(t, ran)
}

func TestRunArgs(t *testing.T) {
	tests := []struct {
		name      string
		samplers  []string
		extraArgs []string
		expected  []string
	}{
		{"single sampler", []string{"thermal"}, nil, []string{
			"-f", "plist", "-n", "1", "-i", "2500", "--samplers", "thermal",
		}},
		{"multiple samplers", []string{"cpu_power", "gpu_power", "ane_power"}, nil, []string{
			"-f", "plist", "-n", "1", "-i", "2500", "--samplers", "cpu_power,gpu_power,ane_power",
		}},
		{"extra args", []string{"tasks"}, []string{"--show-process-energy"}, []string{
			"-f", "plist", "-n", "1", "-i", "2500", "--samplers", "tasks", "--show-process-energy",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &recordingRunner{}
			var output testOutput
			ran, err := Run(utils.Runner{Runner: recorder}, utils.MockFileSystem{FileExists: true}, 2500,
				tt.samplers, &output, tt.extraArgs...)
			require.NoError(t, err)
			assert.True(t, ran)
			assert.Equal(t, "/usr/bin/powermetrics", recorder.name)
			assert.Equal(t, tt.expected, recorder.args)
			assert.Equal(t, "Nominal", output.ThermalPressure)
		})
	}
}

func TestRunCommandError(t *testing.T) {
	runner := utils.Runner{Runner: utils.MockCmdRunner{Err: errors.New("boom")}}
	ran, err := Run(runner, utils.MockFileSystem{FileExists: true}, 1000, []string{"thermal"}, &testOutput{})
	assert.EqualError(t, err, "running powermetrics: boom")
	assert.False(t, ran)
}

func TestRunUnmarshalError(t *testing.T) {
	runner := utils.Runner{Runner: utils.MockCmdRunner{Output: "not a plist"}}
	ran, err := Run(runner, utils.MockFileSystem{FileExists: true}, 1000, []string{"thermal"}, &testOutput{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unmarshalling powermetrics output: ")
	assert.False(t, ran)
}
