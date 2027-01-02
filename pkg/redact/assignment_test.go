package redact

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// TestAssignmentsWithNoDash: a credential assigned to a name with no dash, as an environment
// variable is, is redacted wherever it is in the text. A name that announces none keeps its value.
func TestAssignmentsWithNoDash(t *testing.T) {
	for input, want := range map[string]string{
		"API_KEY=xyz":                           "API_KEY=[REDACTED]",
		"/Users/alice/API_KEY=xyz":              "/Users/alice/API_KEY=[REDACTED]",
		"/Users/alice/api-key=xyz/repo":         "/Users/alice/api-key=[REDACTED]",
		"docker run -e GITHUB_TOKEN=opaque img": "docker run -e GITHUB_TOKEN=[REDACTED] img",
		"FOO=DB_PASSWORD=opaque":                "FOO=DB_PASSWORD=[REDACTED]",
		"AWS_SECRET_ACCESS_KEY= opaque":         "AWS_SECRET_ACCESS_KEY=[REDACTED]",
		"SSH_PRIVATE_KEY=opaque":                "SSH_PRIVATE_KEY=[REDACTED]",
		"--env=API_KEY=opaque":                  "--env=API_KEY=[REDACTED]",
		"API_KEY=[REDACTED]":                    "API_KEY=[REDACTED]",
		"/Users/alice/key=value":                "/Users/alice/key=value",
		"/Users/alice/monkey=banana":            "/Users/alice/monkey=banana",
		"NODE_ENV=production":                   "NODE_ENV=production",
		"/Users/alice/token-service":            "/Users/alice/token-service",
		"API_KEY=":                              "API_KEY=",
	} {
		if got := Secret(input); got != want {
			t.Errorf("Secret(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestAssignmentsWithSpacesInTheValue: a value ends at the next space, unless a quote or a backslash
// at or before it can put that space inside the value. Then the rest of the string is redacted.
func TestAssignmentsWithSpacesInTheValue(t *testing.T) {
	for in, want := range map[string]string{
		`x --token=opaque y --title="two words"`:     `x --token=[REDACTED] y --title="two words"`,
		`x --token=b3BhcXVl== y`:                     `x --token=[REDACTED] y`,
		`x --token= --api-key= opaque y`:             `x --token=[REDACTED] y`,
		`env API_KEY= AUTH_TOKEN=opaque tool`:        `env API_KEY=[REDACTED] tool`,
		`--env=API_KEY=two opaque`:                   `--env=API_KEY=[REDACTED]`,
		`x --accesskey=opaque --privatekey=opaque y`: `x --accesskey=[REDACTED] --privatekey=[REDACTED] y`,

		`docker run -e AUTH_TOKEN="Bearer opaque" img`:              `docker run -e AUTH_TOKEN=[REDACTED]`,
		`docker run -e "AUTH_TOKEN=Bearer opaque" img`:              `docker run -e "AUTH_TOKEN=[REDACTED]`,
		`docker run --env=AUTH_TOKEN='Bearer opaque' img`:           `docker run --env=AUTH_TOKEN=[REDACTED]`,
		`docker run -e AUTH_TOKEN=Bearer\ opaque img`:               `docker run -e AUTH_TOKEN=[REDACTED]`,
		`x "FOO=/x/API_KEY=two opaque" y`:                           `x "FOO=/x/API_KEY=[REDACTED]`,
		`sh -c "NODE_ENV=prod API_KEY=" "AUTH_TOKEN=Bearer opaque"`: `sh -c "NODE_ENV=prod API_KEY=[REDACTED]`,
		`sh -c "export 'API_KEY=one';AUTH_TOKEN='Bearer opaque'"`:   `sh -c "export 'API_KEY=[REDACTED]`,
		`x "--token="opaque "c"`:                                    `x "--token=[REDACTED]`,
		`/Users/alice/API_KEY="two opaque"/repo`:                    `/Users/alice/API_KEY=[REDACTED]`,
		`x --title=it's --token=opaque bob's`:                       `x --title=it's --token=[REDACTED]`,

		"x --token=\u2028 opaque y":                                 `x --token=[REDACTED] y`,
		`1password-mcp==1.0.0`:                                      `1password-mcp==1.0.0`,
		`--from=tiktoken==0.9.0`:                                    `--from=tiktoken==0.9.0`,
		`x tokenizers==0.20.0 y`:                                    `x tokenizers==0.20.0 y`,
		`/Users/alice/API_KEY==opaque/repo`:                         `/Users/alice/API_KEY=[REDACTED]`,
		`x API_KEY==4opaque y`:                                      `x API_KEY=[REDACTED] y`,
		`uvx tokenizers==1!2.0.post1,<3`:                            `uvx tokenizers==1!2.0.post1,<3`,
		`x --token==opaque y`:                                       `x --token=[REDACTED] y`,
		`x "NODE_ENV=two words" y`:                                  `x "NODE_ENV=two words" y`,
		`x --token= `:                                               `x --token= `,
		"/x/AKIAFFFFFFFFFFFFFFFF_API_KEY= opaque/y":                 "/x/[REDACTED]_API_KEY=[REDACTED]",
		"env API_KEY= AKIAFFFFFFFFFFFFFFFF_API_KEY= opaque tool":    "env API_KEY=[REDACTED] tool",
		"x sk-aaaaaaaaaaaaaaaaaaaaaaaa_API_KEY=opaque y":            "x [REDACTED]=[REDACTED] y",
		"uvx --from=gitlab-ci-pipeline-exporter-tools==1.2.3 x":     "uvx --from=[REDACTED]==1.2.3 x",
		"/x/ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaAPI_KEY=opaque": "/x/[REDACTED]_KEY=[REDACTED]",
		"x AKIAFFFFFFFFFFFFFFFF--token= opaque y":                   "x [REDACTED]--token=[REDACTED] y",
		"/x/AKIAFFFFFFFFFFFFFFFF_API_KEY=opaque/y":                  "/x/[REDACTED]_API_KEY=[REDACTED]",
		"x AKIAFFFFFFFFFFFFFFFF== y":                                "x [REDACTED]== y",
	} {
		if got := Secret(in); got != want {
			t.Errorf("Secret(%q) = %q, want %q", in, got, want)
		}
	}
}

// secretPieces are the parts the tests below join. OPAQUE is in every value of a credential name.
var secretPieces = []string{
	`"`, `'`, `\"`, `\`, ` `, `=`, `/`, `x`, "\n", "\u00a0", `--env=`, `NODE_ENV=prod`, `--token=`,
	`API_KEY=`, `API_KEY=OPAQUE`, `--token="a OPAQUE"`, `"API_KEY=a OPAQUE"`, `'--token=a OPAQUE'`,
	`[REDACTED]`,
}

// TestSecretTwiceIsSecretOnce: a published value goes through Secret at more than one layer.
func TestSecretTwiceIsSecretOnce(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 50000 {
		var in strings.Builder
		for range 1 + random.IntN(9) {
			in.WriteString(secretPieces[random.IntN(len(secretPieces))])
		}
		once := Secret(in.String())
		if twice := Secret(once); twice != once {
			t.Fatalf("Secret(%q) = %q, then %q", in.String(), once, twice)
		}
	}
}

// TestSecretFindsEachArgument: a credential in an argument is redacted whatever arguments are
// around it, and however the quotes nest.
func TestSecretFindsEachArgument(t *testing.T) {
	arguments := []string{
		`img`, `"an img"`, `--port=80`, `--title='a b'`, `"--title=a b`, `it's`, `;`, `API_KEY=`, `"API_KEY="`,
		`--env=`, `API_KEY=OPAQUE`, `--token="a OPAQUE"`, `--token='a OPAQUE'`, `"API_KEY=a OPAQUE"`,
		`\"--token=a \\\" OPAQUE\"`, `--env=API_KEY="a OPAQUE"`, `/x/--token=OPAQUE`, `API_KEY=a\ OPAQUE`,
	}
	random := rand.New(rand.NewPCG(3, 4))
	for range 50000 {
		in := "run"
		for range 1 + random.IntN(6) {
			in += []string{" ", " ", ";", "\n", ","}[random.IntN(5)] + arguments[random.IntN(len(arguments))]
		}
		if got := Secret(in); strings.Contains(got, "OPAQUE") {
			t.Fatalf("Secret(%q) = %q", in, got)
		}
	}
}

// TestSecretIsLinear: these fields come from a file a user controls, and the watchdog kills an
// extension that spends too long. Four times the input takes about four times as long, and sixteen
// if a search is repeated for every assignment. A short time is too uneven to compare.
func TestSecretIsLinear(t *testing.T) {
	for _, piece := range []string{
		`'a=1'\"b=`, `--token=\"`, ` --token="\"`, `"--token=`, `"API_KEY=\" `, `API_KEY= `, `API_KEY='`,
		`-a=`, `a`, `=`, `token-`, `"`, `\`, `ghp_`, `eyJa.eyJa.a`, `[REDACTED]=`,
	} {
		took := func(size int) time.Duration {
			in := "x " + strings.Repeat(piece, size/len(piece))
			started := time.Now()
			Secret(in)
			return time.Since(started)
		}
		small := took(1 << 16)
		if large := took(1 << 18); large > 2*time.Second && large > 10*small {
			t.Errorf("256 KiB of %q took %v, and 64 KiB %v", piece, large, small)
		}
	}
}
