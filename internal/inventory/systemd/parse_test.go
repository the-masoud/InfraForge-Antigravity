package systemd

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/inventory"
)

func itemView(items []inventory.Item) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		parts := []string{item.Identity()}
		for _, attribute := range item.Attributes() {
			parts = append(parts, attribute.Name+"="+attribute.Value)
		}
		result = append(result, strings.Join(parts, "|"))
	}
	return result
}

func TestParseServiceUnitFilesValidGrammarAndMetadata(t *testing.T) {
	payload := []byte("Zed.service enabled-runtime -\r\nfoo@.service disabled\r\n" +
		"Foo.service future-state future-preset\r\nalias\\x2dname.service alias\r\nlast.service static")
	items, err := parseServiceUnitFiles(context.Background(), payload, MaxServiceRecords)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Foo.service|preset=future-preset|unit_file_state=future-state",
		"Zed.service|preset=-|unit_file_state=enabled-runtime",
		"alias\\x2dname.service|unit_file_state=alias",
		"foo@.service|unit_file_state=disabled",
		"last.service|unit_file_state=static",
	}
	if got := itemView(items); !reflect.DeepEqual(got, want) {
		t.Fatalf("items = %v, want %v", got, want)
	}
	for _, item := range items {
		for _, attribute := range item.Attributes() {
			if attribute.Name != "unit_file_state" && attribute.Name != "preset" {
				t.Fatalf("unexpected attribute %q", attribute.Name)
			}
		}
	}
}

func TestParseServiceUnitFilesRejectsNonRecordAndUnsafeInput(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{"one field", []byte("nginx.service\n")},
		{"four fields", []byte("nginx.service enabled enabled extra\n")},
		{"header", []byte("UNIT FILE STATE\n")},
		{"footer", []byte("1 unit files listed.\n")},
		{"whitespace only", []byte(" \t\n")},
		{"blank first", []byte("\nnginx.service enabled\n")},
		{"blank internal", []byte("nginx.service enabled\n\nssh.service enabled\n")},
		{"blank trailing record", []byte("nginx.service enabled\n\n")},
		{"bare carriage return", []byte("nginx.service\renabled\n")},
		{"bare trailing carriage return", []byte("nginx.service enabled\r")},
		{"non service", []byte("nginx.socket enabled\n")},
		{"invalid UTF-8", []byte{0xff, ' ', 'x'}},
		{"NUL", []byte("bad\x00.service enabled\n")},
		{"ANSI", []byte("\x1b[31mnginx.service enabled\n")},
		{"oversized identity", []byte(strings.Repeat("x", inventory.MaxItemIdentityBytes) + ".service enabled\n")},
		{"oversized state", []byte("nginx.service " + strings.Repeat("x", MaxMetadataTokenBytes+1) + "\n")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseServiceUnitFiles(context.Background(), test.payload, MaxServiceRecords); !errors.Is(err, ErrMalformed) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestParseServiceUnitFilesDuplicateAndRecordBounds(t *testing.T) {
	identical, err := parseServiceUnitFiles(context.Background(),
		[]byte("a.service enabled\na.service enabled\n"), MaxServiceRecords)
	if err != nil || !reflect.DeepEqual(itemView(identical), []string{"a.service|unit_file_state=enabled"}) {
		t.Fatalf("identical duplicate items=%v err=%v", itemView(identical), err)
	}
	for _, payload := range []string{
		"a.service enabled\na.service disabled\n",
		"a.service enabled -\na.service enabled\n",
	} {
		if _, err := parseServiceUnitFiles(context.Background(), []byte(payload), MaxServiceRecords); !errors.Is(err, ErrMalformed) {
			t.Fatalf("conflicting duplicate error = %v", err)
		}
	}

	const testLimit = 4
	accepted := strings.Repeat("same.service enabled\n", testLimit)
	if items, err := parseServiceUnitFiles(context.Background(), []byte(accepted), testLimit); err != nil || len(items) != 1 {
		t.Fatalf("record maximum items=%d err=%v", len(items), err)
	}
	rejected := accepted + "same.service enabled\n"
	if _, err := parseServiceUnitFiles(context.Background(), []byte(rejected), testLimit); !errors.Is(err, ErrMalformed) {
		t.Fatalf("record maximum+1 error=%v", err)
	}
}

func TestParseServiceUnitFilesActualRecordMaximum(t *testing.T) {
	payload := []byte(strings.Repeat("same.service enabled\n", MaxServiceRecords))
	items, err := parseServiceUnitFiles(context.Background(), payload, MaxServiceRecords)
	if err != nil || len(items) != 1 {
		t.Fatalf("maximum records items=%d err=%v", len(items), err)
	}
	payload = append(payload, []byte("same.service enabled\n")...)
	if _, err := parseServiceUnitFiles(context.Background(), payload, MaxServiceRecords); !errors.Is(err, ErrMalformed) {
		t.Fatalf("maximum records+1 error=%v", err)
	}
}

func TestParseServiceUnitFilesUniqueItemBound(t *testing.T) {
	var builder strings.Builder
	for index := 0; index <= inventory.MaxSnapshotItems; index++ {
		fmt.Fprintf(&builder, "unit-%04d.service enabled\n", index)
	}
	if _, err := parseServiceUnitFiles(context.Background(), []byte(builder.String()), MaxServiceRecords); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unique item bound error=%v", err)
	}
}

func TestParseServiceUnitFilesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := parseServiceUnitFiles(ctx, []byte("a.service enabled\n"), MaxServiceRecords); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error=%v", err)
	}
}

func TestParseServiceUnitFilesCancellationDuringParsing(t *testing.T) {
	ctx := &cancelAfterChecksContext{Context: context.Background(), remaining: 2}
	_, err := parseServiceUnitFiles(ctx, []byte("a.service enabled\nb.service enabled\nc.service enabled\n"), MaxServiceRecords)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-parse cancellation error=%v", err)
	}
}

type cancelAfterChecksContext struct {
	context.Context
	remaining int
}

func (ctx *cancelAfterChecksContext) Err() error {
	ctx.remaining--
	if ctx.remaining < 0 {
		return context.Canceled
	}
	return nil
}
