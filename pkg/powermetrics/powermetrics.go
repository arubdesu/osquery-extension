// Package powermetrics contains the logic shared by tables that sample macOS powermetrics.
package powermetrics

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
)

const binaryPath = "/usr/bin/powermetrics"

// ParseInterval returns the value of the last equality constraint on the interval column that
// parses as an integer, or defaultInterval when there is none. A later value that does not parse
// leaves an earlier one in place, which is why this is not utils.LastEquality.
func ParseInterval(queryContext table.QueryContext, defaultInterval int) int {
	interval := defaultInterval
	if constraintList, present := queryContext.Constraints["interval"]; present {
		for _, constraint := range constraintList.Constraints {
			if constraint.Operator == table.OperatorEquals {
				if parsed, err := strconv.Atoi(constraint.Expression); err == nil {
					interval = parsed
				}
			}
		}
	}

	return interval
}

// Run samples powermetrics once in plist format and unmarshals the result into out. The samplers
// are comma-joined and extraArgs are appended after them. It returns false with no error when the
// powermetrics binary does not exist, leaving out untouched.
func Run(
	r utils.Runner, fs utils.FileSystem, interval int, samplers []string, out any, extraArgs ...string,
) (bool, error) {
	_, err := fs.Stat(binaryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}

	args := []string{
		"-f", "plist",
		"-n", "1",
		"-i", strconv.Itoa(interval),
		"--samplers", strings.Join(samplers, ","),
	}
	args = append(args, extraArgs...)
	output, err := r.Runner.RunCmd(binaryPath, args...)
	if err != nil {
		return false, fmt.Errorf("running powermetrics: %w", err)
	}

	if err := plist.Unmarshal(output, out); err != nil {
		return false, fmt.Errorf("unmarshalling powermetrics output: %w", err)
	}

	return true, nil
}
