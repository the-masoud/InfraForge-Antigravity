package linux

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestParseOSReleaseSupportedSyntax(t *testing.T) {
	payload := []byte(`# comment
ID=ubuntu
NAME='Ubuntu Linux'
PRETTY_NAME="Ubuntu \"Noble\""
VERSION_ID="24.04"
UNKNOWN_KEY=ignored
`)
	values, err := parseOSRelease(payload)
	if err != nil {
		t.Fatal(err)
	}
	if values["ID"] != "ubuntu" || values["NAME"] != "Ubuntu Linux" ||
		values["PRETTY_NAME"] != `Ubuntu "Noble"` || values["VERSION_ID"] != "24.04" {
		t.Fatalf("parsed values = %#v", values)
	}
}

func TestParseOSReleaseRejectsMalformedAndDuplicateInput(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"malformed line", []byte("ID=ubuntu\nnot-an-entry\n")},
		{"duplicate", []byte("ID=ubuntu\nID=debian\n")},
		{"unterminated quote", []byte("NAME=\"Ubuntu\n")},
		{"unescaped inner quote", []byte("NAME=\"Ubu\"ntu\"\n")},
		{"invalid UTF-8", []byte{0xff, 0xfe}},
		{"NUL", []byte("ID=ubu\x00ntu\n")},
		{"control", []byte("ID=ubuntu\x01\n")},
		{"unicode control", []byte("ID=ubuntu\xc2\x85\n")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseOSRelease(test.payload); err == nil {
				t.Fatalf("malformed os-release accepted: %q", test.payload)
			}
		})
	}
}

func TestOSReleaseMissingOptionalFieldsDoesNotInventFacts(t *testing.T) {
	facts, err := normalizeOperation(OperationReadOSRelease, []byte("ID=alpine\nVERSION_ID=\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 || facts[0].Name != FactSystemOSID || facts[0].Value != "alpine" {
		t.Fatalf("facts = %+v", facts)
	}
}

func TestRemoteSingleLineNormalization(t *testing.T) {
	tests := []struct {
		name      string
		operation DiscoveryOperation
		payload   []byte
		factName  string
		value     string
		wantError bool
	}{
		{"kernel release", OperationReadKernelRelease, []byte("6.8.0-generic\n"), FactSystemKernelRelease, "6.8.0-generic", false},
		{"architecture", OperationReadMachineArchitecture, []byte("aarch64\n"), FactSystemMachineArchitecture, "aarch64", false},
		{"hostname", OperationReadHostname, []byte("srv-db\n"), FactSystemHostname, "srv-db", false},
		{"embedded newline", OperationReadHostname, []byte("srv\nother\n"), "", "", true},
		{"hostname NUL", OperationReadHostname, []byte("srv\x00db\n"), "", "", true},
		{"oversized architecture", OperationReadMachineArchitecture, []byte(strings.Repeat("a", 129)), "", "", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts, err := normalizeOperation(test.operation, test.payload)
			if test.wantError {
				if err == nil {
					t.Fatalf("malformed value accepted: %+v", facts)
				}
				return
			}
			if err != nil || len(facts) != 1 || facts[0].Name != test.factName || facts[0].Value != test.value {
				t.Fatalf("facts=%+v err=%v", facts, err)
			}
		})
	}
}

func TestParseOnlineLogicalCPUCount(t *testing.T) {
	tests := []struct {
		value     string
		want      uint64
		wantError bool
	}{
		{"0", 1, false},
		{"0-3", 4, false},
		{"0-3,8-11", 8, false},
		{"3-0", 0, true},
		{"0-3,3-4", 0, true},
		{"0-3,2", 0, true},
		{"0-", 0, true},
		{"0--3", 0, true},
		{"0,", 0, true},
		{"0, 1", 0, true},
		{"01", 0, true},
		{"-1", 0, true},
		{"0-18446744073709551615", 0, true},
		{"18446744073709551616", 0, true},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := parseOnlineLogicalCPUCount([]byte(test.value))
			if test.wantError && err == nil {
				t.Fatalf("invalid CPU list accepted with count %d", got)
			}
			if !test.wantError && (err != nil || got != test.want) {
				t.Fatalf("count=%d err=%v want=%d", got, err, test.want)
			}
		})
	}
}

func TestParseMemTotalBytes(t *testing.T) {
	tests := []struct {
		name      string
		payload   string
		want      uint64
		wantError bool
	}{
		{"normal", "MemTotal: 8192 kB\n", 8192 * 1024, false},
		{"whitespace", " MemTotal :\t 16   kB \n", 16 * 1024, false},
		{"zero", "MemTotal: 0 kB\n", 0, false},
		{"missing", "MemFree: 1 kB\n", 0, true},
		{"duplicate", "MemTotal: 1 kB\nMemTotal: 2 kB\n", 0, true},
		{"malformed", "MemTotal: nope kB\n", 0, true},
		{"negative", "MemTotal: -1 kB\n", 0, true},
		{"unit", "MemTotal: 1 MB\n", 0, true},
		{"truncated", "MemTotal:\n", 0, true},
		{"overflow", "MemTotal: " + strconv.FormatUint(^uint64(0)/1024+1, 10) + " kB\n", 0, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseMemTotalBytes([]byte(test.payload))
			if test.wantError && err == nil {
				t.Fatalf("invalid MemTotal accepted with %d bytes", got)
			}
			if !test.wantError && (err != nil || got != test.want) {
				t.Fatalf("bytes=%d err=%v want=%d", got, err, test.want)
			}
		})
	}
}

func TestMaximumMemTotalRemainsExactCanonicalDecimalFact(t *testing.T) {
	kilobytes := ^uint64(0) / 1024
	want := strconv.FormatUint(kilobytes*1024, 10)
	facts, err := normalizeOperation(OperationReadMemoryInformation,
		[]byte("MemTotal: "+strconv.FormatUint(kilobytes, 10)+" kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 || facts[0].ValueType != domain.FactValueNumber || facts[0].Value != want {
		t.Fatalf("memory fact = %+v, want exact decimal %s", facts, want)
	}
	result := domain.DiscoveryResult{ServerID: 1, Source: domain.DiscoverySourceLocalAgent,
		CollectedAt: time.Unix(1, 0).UTC(), Facts: facts}
	if err := domain.ValidateDiscoveryResult(result); err != nil {
		t.Fatalf("exact maximum memory fact failed domain validation: %v", err)
	}
}
