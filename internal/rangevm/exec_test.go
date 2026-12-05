package rangevm

import (
	"testing"
)

func TestPrintable(t *testing.T) {
	cases := []struct {
		in    string
		limit int
		want  string
	}{
		{"plain text 7.2.8", 100, "plain text 7.2.8"},
		{"\x1b[31mred", 100, `\x1b[31mred`},
		{"line\nforged", 100, `line\x0aforged`},
		{`a\x1b`, 100, `a\x5cx1b`},
		{`end"quote`, 100, `end\x22quote`},
		{"é", 100, `\xc3\xa9`},
		{"\u202e", 100, `\xe2\x80\xae`},
		{"abcdef", 3, "abc"},
		{"a\x1b", 4, "a"},
		{"", 10, ""},
	}
	for _, c := range cases {
		if got := Printable(c.in, c.limit); got != c.want {
			t.Errorf("Printable(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func FuzzPrintable(f *testing.F) {
	f.Add("\x1b[31m\\\n\u202e", 16)
	f.Fuzz(func(t *testing.T, s string, limit int) {
		limit = int(uint(limit) % 4096)
		got := Printable(s, limit)
		if len(got) > limit {
			t.Fatalf("%d bytes over the limit %d", len(got), limit)
		}
		for i := 0; i < len(got); i++ {
			if got[i] < 0x20 || got[i] > 0x7e {
				t.Fatalf("byte %#x at %d", got[i], i)
			}
		}
	})
}
