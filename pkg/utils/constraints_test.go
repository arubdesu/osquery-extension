package utils

import (
	"reflect"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
)

func queryOn(column string, constraints ...table.Constraint) table.QueryContext {
	return table.QueryContext{Constraints: map[string]table.ConstraintList{
		column: {Constraints: constraints},
	}}
}

func TestEqualityConstraints(t *testing.T) {
	if got := EqualityConstraints(table.QueryContext{}, "user"); got != nil {
		t.Errorf("no constraint: got %v, want nil", got)
	}
	got := EqualityConstraints(queryOn("user", equals("alice"), equals("bob")), "user")
	if !reflect.DeepEqual(got, map[string]struct{}{"alice": {}, "bob": {}}) {
		t.Errorf("two equalities: got %v", got)
	}
	mixed := queryOn("user", equals("alice"),
		table.Constraint{Operator: table.OperatorLike, Expression: "b%"})
	if got := EqualityConstraints(mixed, "user"); got != nil {
		t.Errorf("a mixed operator list widens to every row, got %v", got)
	}
	if got := EqualityConstraints(queryOn("user", equals("")), "user"); len(got) != 1 {
		t.Errorf("an empty-string equality is a constraint, got %v", got)
	}
	if got := EqualityConstraints(queryOn("user", equals("alice")), "uid"); got != nil {
		t.Errorf("a constraint on another column says nothing about this one, got %v", got)
	}
}

func equals(value string) table.Constraint {
	return table.Constraint{Operator: table.OperatorEquals, Expression: value}
}

func like(value string) table.Constraint {
	return table.Constraint{Operator: table.OperatorLike, Expression: value}
}

func TestLastEquality(t *testing.T) {
	tests := []struct {
		name      string
		qc        table.QueryContext
		wantValue string
		wantFound bool
	}{
		{"absent column", queryOn("other", equals("a")), "", false},
		{"no constraints", table.QueryContext{}, "", false},
		{"single equality", queryOn("col", equals("a")), "a", true},
		{"multiple equalities last wins", queryOn("col", equals("a"), equals("b")), "b", true},
		{"mixed operators ignores non-equality", queryOn("col", equals("a"), like("b%")), "a", true},
		{"only non-equality", queryOn("col", like("b%")), "", false},
		{"empty string equality", queryOn("col", equals("a"), equals("")), "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotValue, gotFound := LastEquality(tt.qc, "col")
			if gotValue != tt.wantValue || gotFound != tt.wantFound {
				t.Errorf("LastEquality() = (%q, %v), want (%q, %v)",
					gotValue, gotFound, tt.wantValue, tt.wantFound)
			}
		})
	}
}

func TestAllEqualities(t *testing.T) {
	tests := []struct {
		name string
		qc   table.QueryContext
		want []string
	}{
		{"absent column", queryOn("other", equals("a")), nil},
		{"single equality", queryOn("col", equals("a")), []string{"a"}},
		{"order kept", queryOn("col", equals("b"), equals("a")), []string{"b", "a"}},
		{"duplicates kept", queryOn("col", equals("a"), equals("a")), []string{"a", "a"}},
		{"mixed operators ignores non-equality", queryOn("col", equals("a"), like("b%"), equals("c")),
			[]string{"a", "c"}},
		{"only non-equality", queryOn("col", like("b%")), nil},
		{"empty string equality", queryOn("col", equals("")), []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AllEqualities(tt.qc, "col"); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("AllEqualities() = %#v, want %#v", got, tt.want)
			}
		})
	}
}
