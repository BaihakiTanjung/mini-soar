package httpapi

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
)

// TestPyJSONCorpus checks pyDecode against (offset, msg) pairs produced by
// CPython's json.loads for a corpus of malformed bodies. The corpus file is
// optional (generated out of band with python3); skip when absent so the suite
// stays hermetic.
func TestPyJSONCorpus(t *testing.T) {
	f, err := os.Open("testdata/json_corpus.jsonl")
	if err != nil {
		t.Skipf("no corpus: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		var rec struct {
			Doc string `json:"doc"`
			Pos int    `json:"pos"`
			Msg string `json:"msg"`
			OK  bool   `json:"ok"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("corpus line %d: %v", n, err)
		}
		n++
		_, jerr := pyDecode([]byte(rec.Doc))
		if rec.OK {
			if jerr != nil {
				t.Fatalf("%q: expected success, got %d %q", rec.Doc, jerr.pos, jerr.msg)
			}
			continue
		}
		if jerr == nil {
			t.Fatalf("%q: expected error at %d %q", rec.Doc, rec.Pos, rec.Msg)
		}
		if jerr.pos != rec.Pos || jerr.msg != rec.Msg {
			t.Fatalf("%q: got (%d,%q), want (%d,%q)", rec.Doc, jerr.pos, jerr.msg, rec.Pos, rec.Msg)
		}
	}
	if n == 0 {
		t.Fatal("empty corpus")
	}
	t.Logf("checked %d corpus entries", n)
}
