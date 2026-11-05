package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"wikipedia.org", "wikipedia.org", true},
		{"wikipedia.org", "www.wikipedia.org", false},
		{"*wikipedia.org", "zh.wikipedia.org", true},
		{"*wikipedia.org", "wikipedia.org", true},
		{"*wikipedia.org", "wikinews.org", false},
		{"*google*", "www.google.com", true},
		{"*google*", "googleapis.com", true},
		{"*google*", "example.com", false},
		{"*.googlevideo.com", "r1.googlevideo.com", true},
		{"disney.*.edge.bamgrid.com", "disney.images.edge.bamgrid.com", true},
		{"*", "anything.example", true},
	}
	for _, c := range cases {
		if got := WildcardMatch(c.pattern, c.host); got != c.want {
			t.Errorf("WildcardMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestPatternExcludeAndComment(t *testing.T) {
	p, ok := CompilePattern("*.yahoo.com^*.media.yahoo.com")
	if !ok {
		t.Fatal("pattern should compile")
	}
	if !p.Matches("www.yahoo.com") {
		t.Error("www.yahoo.com should match")
	}
	if p.Matches("a.media.yahoo.com") {
		t.Error("excluded host must not match")
	}
	if _, ok := CompilePattern("^disabled.example"); ok {
		t.Error("^ prefixed pattern must be dropped")
	}
}

func TestRuleFlagsAndOrder(t *testing.T) {
	data := []byte(`[
	  [["#browser-only.test"],"a.example","1.1.1.1"],
	  [["$global-only.test"],"b.example","2.2.2.2"],
	  [["*.test"],"c.example","3.3.3.3"]
	]`)
	set, err := Parse(data, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if r := set.Match("browser-only.test", ModeBrowser); r == nil || *r.SNI != "a.example" {
		t.Errorf("browser mode should honour # rules, got %+v", r)
	}
	if r := set.Match("browser-only.test", ModeGlobal); r == nil || *r.SNI != "c.example" {
		t.Errorf("global mode must skip # rules and fall through, got %+v", r)
	}
	if r := set.Match("global-only.test", ModeGlobal); r == nil || *r.SNI != "b.example" {
		t.Errorf("global mode should honour $ rules, got %+v", r)
	}
	if r := set.Match("global-only.test", ModeBrowser); r == nil || *r.SNI != "c.example" {
		t.Errorf("browser mode must skip $ rules and fall through, got %+v", r)
	}
	if r := set.Match("sub.test", ModeAll); r == nil || *r.SNI != "c.example" {
		t.Errorf("all mode should match the catch-all, got %+v", r)
	}
}

func TestParseRealRules(t *testing.T) {
	set, err := Parse(Embedded, "embedded")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) < 100 {
		t.Fatalf("expected many rules, got %d", len(set.Rules))
	}
	if r := set.Match("www.google.com", ModeBrowser); r == nil || r.SNI == nil || *r.SNI != "g.cn" {
		t.Errorf("www.google.com should spoof SNI to g.cn, got %+v", r)
	}
	if r := set.Match("images.prismic.io", ModeBrowser); r == nil || *r.SNI != "imgix.net" || r.Target != "151.101.78.208" {
		t.Errorf("images.prismic.io rule mismatch: %+v", r)
	}
	if set.Match("example.com", ModeBrowser) != nil {
		t.Error("example.com should not match any rule")
	}
	if r := set.Match("lists.wikimedia.org", ModeBrowser); r != nil {
		t.Errorf("lists.wikimedia.org is excluded from the wikipedia rule, got %+v", r)
	}
}

func TestParseLenient(t *testing.T) {
	data := []byte(`// comment
	[
	  [["a.test"],"x.test","1.1.1.1"], /* block */
	  [["b.test"],null,"2.2.2.2"],
	]`)
	set, err := Parse(data, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(set.Rules))
	}
	if set.Rules[1].SNI != nil {
		t.Error("null SNI should stay nil (extension removed)")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM":       "example.com",
		"example.com:443":   "example.com",
		"example.com.":      "example.com",
		"[::1]:443":         "::1",
		"user@example.com":  "user@example.com", // not a host form we port-split
		"  spaced.example ": "spaced.example",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMirrorURLs(t *testing.T) {
	in := "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json"
	got := MirrorURLs(in)
	if len(got) < 2 {
		t.Fatalf("expected mirrors, got %v", got)
	}
	if got[0] != in {
		t.Errorf("original URL must stay first, got %v", got)
	}
	if out := MirrorURLs("https://example.com/rules.json"); len(out) != 1 {
		t.Errorf("non-jsdelivr URL should not be mirrored, got %v", out)
	}
}

func TestStoreBootstrapFallsBackToEmbedded(t *testing.T) {
	dir := t.TempDir()
	s := NewStore("http://127.0.0.1:1/none.json", filepath.Join(dir, "missing.json"), nil)
	if err := s.Bootstrap(); err != nil {
		t.Fatalf("bootstrap should fall back to embedded rules: %v", err)
	}
	if s.Current() == nil || len(s.Current().Rules) < 100 {
		t.Fatal("embedded rules not loaded")
	}
	// A corrupt cache file must not poison startup.
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore("http://127.0.0.1:1/none.json", filepath.Join(dir, "broken.json"), nil)
	if err := s2.Bootstrap(); err != nil {
		t.Fatalf("bootstrap should survive a corrupt cache: %v", err)
	}
}
