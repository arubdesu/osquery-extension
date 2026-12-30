package conda_packages

import "testing"

// TestSameFinalPathRefusesACaseDistinctJunction: a junction `env` to its sibling `ENV` in a
// case-sensitive directory states a path that differs from the one opened only in case, which is
// refused there, while the same difference in a directory that does not distinguish case, and a
// drive letter or share in another case, are accepted.
func TestSameFinalPathRefusesACaseDistinctJunction(t *testing.T) {
	sensitive := map[string]bool{`C:\scan`: true}
	var asked []string
	distinguishes := func(dir string) bool {
		asked = append(asked, dir)
		return sensitive[dir]
	}
	for _, test := range []struct {
		name, got, want string
		volume          int
		same            bool
	}{
		{"junction to a case-distinct sibling", `C:\scan\ENV\prefix`, `C:\scan\env\prefix`, 2, false},
		{"exact", `C:\scan\env\prefix`, `C:\scan\env\prefix`, 2, true},
		{"case in a case-insensitive directory", `C:\Users\Alice`, `C:\users\alice`, 2, true},
		{"drive letter", `C:\scan\env`, `c:\scan\env`, 2, true},
		{"share", `\\host\Share\scan\env`, `\\HOST\share\scan\env`, 12, true},
		{"another name", `C:\scan\other`, `C:\scan\env`, 2, false},
		{"another depth", `C:\scan\env\prefix`, `C:\scan\env`, 2, false},
		{"another volume", `D:\scan\env`, `C:\scan\env`, 2, false},
	} {
		if got := sameFinalPath(test.got, test.want, test.volume, distinguishes); got != test.same {
			t.Errorf("%s: %q opened at %q: same %v, want %v", test.name, test.got, test.want, got,
				test.same)
		}
	}
	asked = nil
	sameFinalPath(`C:\Users\Alice`, `C:\users\alice`, 2, distinguishes)
	if len(asked) != 2 || asked[0] != `C:\` || asked[1] != `C:\Users` {
		t.Errorf("asked about %q, want the directories each differing component is in, as stated",
			asked)
	}
	undecided := func(string) bool { return true }
	if sameFinalPath(`C:\Users\Alice`, `C:\users\alice`, 2, undecided) {
		t.Errorf("a case difference in a directory whose case sensitivity is unread was accepted")
	}
}
