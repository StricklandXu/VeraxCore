package scanner

import (
	"testing"
)

func TestNmapCompressedClosedPortAndInvalidEvidence(t *testing.T) {
	valid := `<nmaprun><scaninfo protocol="tcp" services="3306"/><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><extraports state="closed" count="1"/></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
	facts, err := ParseNmapXML(valid, []int{3306})
	if err != nil || len(facts) != 1 || facts[0].State != "closed" {
		t.Fatalf("compressed closed state: facts=%+v err=%v", facts, err)
	}
	if _, err := ParseNmapXML(valid, []int{8080}); err == nil {
		t.Fatal("a scan outside the requested coverage must not be accepted")
	}
	if _, err := ParseNmapXML(`<nmaprun><host>`, []int{3306}); err == nil {
		t.Fatal("truncated XML must not be accepted")
	}
}

func TestNucleiRequiresReliableCompletion(t *testing.T) {
	ids := []string{"veraxcore-debug-exposure"}
	cases := []struct {
		name, stdout, stderr string
		valid                bool
		matches              int
	}{
		{"completed no match", "", `{"errors":"0","requests":"1","templates":"1","total":"1"}`, true, 0},
		{"completed match", `{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8080/debug","info":{"severity":"info"}}`, `{"errors":0,"requests":1,"templates":1,"total":1}`, true, 1},
		{"empty", "", "", false, 0},
		{"request failed", "", `{"errors":"1","requests":"1","templates":"1","total":"1"}`, false, 0},
		{"unfinished", "", `{"errors":"0","requests":"0","templates":"1","total":"1"}`, false, 0},
		{"template not loaded", "", `{"errors":"0","requests":"0","templates":"0","total":"0"}`, false, 0},
		{"malformed finding", `{broken`, `{"errors":0,"requests":1,"templates":1,"total":1}`, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := ParseNucleiOutput(tc.stdout, tc.stderr, ids)
			if (err == nil) != tc.valid || len(findings) != tc.matches {
				t.Fatalf("findings=%+v error=%v", findings, err)
			}
		})
	}
}
