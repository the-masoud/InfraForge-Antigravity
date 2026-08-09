package dpkg

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/inventory"
)

func TestParseInstalledPackagesValidGrammarIdentityAndMetadata(t *testing.T) {
	payload := []byte("libc6\tamd64\t2.39-0ubuntu8.4\r\nlibc6\ti386\t2.39-0ubuntu8.4\n" +
		"foo+bar.baz-qux\tall\t1:2.0~rc1+git-3")
	items, err := parseInstalledPackages(context.Background(), payload, MaxPackageRecords)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"foo+bar.baz-qux:all|architecture=all,package_name=foo+bar.baz-qux,version=1:2.0~rc1+git-3",
		"libc6:amd64|architecture=amd64,package_name=libc6,version=2.39-0ubuntu8.4",
		"libc6:i386|architecture=i386,package_name=libc6,version=2.39-0ubuntu8.4",
	}
	if got := itemView(items); !reflect.DeepEqual(got, want) {
		t.Fatalf("items=%v want=%v", got, want)
	}
}

func TestParseInstalledPackagesRejectsMalformedInput(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{"two fields", []byte("nginx\tamd64\n")},
		{"four fields", []byte("nginx\tamd64\t1\textra\n")},
		{"empty field", []byte("nginx\t\t1\n")},
		{"header", []byte("Package\tArchitecture\tVersion\n")},
		{"footer", []byte("3 packages listed.\n")},
		{"blank", []byte(" \n")},
		{"blank internal", []byte("nginx\tamd64\t1\n\ncurl\tamd64\t1\n")},
		{"bare carriage return", []byte("nginx\tamd64\t1\rcurl\tamd64\t1\n")},
		{"bare trailing carriage return", []byte("nginx\tamd64\t1\r")},
		{"uppercase package", []byte("Nginx\tamd64\t1\n")},
		{"unicode package", []byte("nginxé\tamd64\t1\n")},
		{"one character package", []byte("a\tamd64\t1\n")},
		{"leading punctuation", []byte("-nginx\tamd64\t1\n")},
		{"package colon", []byte("nginx:amd64\tamd64\t1\n")},
		{"package slash", []byte("foo/bar\tamd64\t1\n")},
		{"architecture colon", []byte("nginx\tlinux:amd64\t1\n")},
		{"architecture wildcard", []byte("nginx\tlinux-any\t1\n")},
		{"architecture leading hyphen", []byte("nginx\t-amd64\t1\n")},
		{"architecture non-alphanumeric", []byte("nginx\tamd_64\t1\n")},
		{"version whitespace", []byte("nginx\tamd64\t1 2\n")},
		{"empty version", []byte("nginx\tamd64\t\n")},
		{"version embedded newline", []byte("nginx\tamd64\t1.0\nfragment\n")},
		{"version control", []byte("nginx\tamd64\t1\x00\n")},
		{"version at sign", []byte("nginx\tamd64\t1.0@1\n")},
		{"empty epoch", []byte("nginx\tamd64\t:1.0\n")},
		{"non-digit epoch", []byte("nginx\tamd64\tabc:1.0\n")},
		{"empty after epoch", []byte("nginx\tamd64\t1:\n")},
		{"empty revision", []byte("nginx\tamd64\t1.0-\n")},
		{"colon in upstream", []byte("nginx\tamd64\t1:1.0:2\n")},
		{"oversized package", []byte(strings.Repeat("a", MaxPackageNameBytes+1) + "\tamd64\t1\n")},
		{"oversized architecture", []byte("nginx\t" + strings.Repeat("a", MaxArchitectureBytes+1) + "\t1\n")},
		{"oversized version", []byte("nginx\tamd64\t" + strings.Repeat("a", MaxVersionBytes+1) + "\n")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseInstalledPackages(context.Background(), test.payload, MaxPackageRecords); !errors.Is(err, ErrMalformed) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestParseInstalledPackagesArchitectureFormsAndFinalIdentityBound(t *testing.T) {
	for _, architecture := range []string{
		"amd64", "i386", "all", "hurd-amd64", "musl-linux-riscv64",
		"AMD64", "linux--amd64", "amd64-",
	} {
		payload := []byte("package-name\t" + architecture + "\t1\n")
		if _, err := parseInstalledPackages(context.Background(), payload, MaxPackageRecords); err != nil {
			t.Fatalf("architecture %q rejected: %v", architecture, err)
		}
	}
	for _, wildcard := range []string{"any", "linux-any", "any-amd64", "musl-any-any"} {
		if _, err := parseInstalledPackages(context.Background(), []byte("package-name\t"+wildcard+"\t1\n"), MaxPackageRecords); !errors.Is(err, ErrMalformed) {
			t.Fatalf("architecture wildcard %q error=%v", wildcard, err)
		}
	}
	packageName := strings.Repeat("a", 400)
	architecture := strings.Repeat("b", 40)
	if _, err := parseInstalledPackages(context.Background(), []byte(packageName+"\t"+architecture+"\t1\n"), MaxPackageRecords); err != nil {
		t.Fatalf("bounded final identity rejected: %v", err)
	}
	packageName = strings.Repeat("a", 500)
	architecture = strings.Repeat("b", 20)
	if len(packageName+":"+architecture) <= inventory.MaxItemIdentityBytes {
		t.Fatal("test no longer exceeds final identity bound")
	}
	if _, err := parseInstalledPackages(context.Background(), []byte(packageName+"\t"+architecture+"\t1\n"), MaxPackageRecords); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversized final identity error=%v", err)
	}
}

func TestVersionSyntaxAndExactPreservation(t *testing.T) {
	versions := []string{
		"1.0", "1.0-1", "1:1.0-1", "2:1.4.5-3+deb12u1", "1.0~rc1-1",
		"1.0+really0.9-1", "1.0-1+b1", "1.0-1~bpo12+1", "1.0-beta-1", "1A.0-Revision1",
	}
	for _, version := range versions {
		items, err := parseInstalledPackages(context.Background(), []byte("package-name\tamd64\t"+version+"\n"), MaxPackageRecords)
		if err != nil {
			t.Fatalf("version %q rejected: %v", version, err)
		}
		attributes := items[0].Attributes()
		if attributes[2].Name != "version" || attributes[2].Value != version {
			t.Fatalf("version %q was not preserved: %+v", version, attributes)
		}
	}
}

func TestParseInstalledPackagesDuplicateAndBounds(t *testing.T) {
	identical := []byte("nginx\tamd64\t1\nnginx\tamd64\t1\n")
	items, err := parseInstalledPackages(context.Background(), identical, 2)
	if err != nil || len(items) != 1 {
		t.Fatalf("identical duplicate items=%v err=%v", items, err)
	}
	conflicting := []byte("nginx\tamd64\t1\nnginx\tamd64\t2\n")
	if _, err := parseInstalledPackages(context.Background(), conflicting, 2); !errors.Is(err, ErrMalformed) {
		t.Fatalf("conflicting duplicate error=%v", err)
	}
	if _, err := parseInstalledPackages(context.Background(), identical, 1); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate-heavy record limit error=%v", err)
	}
	maximumDuplicates := []byte(strings.Repeat("nginx\tamd64\t1\n", MaxPackageRecords))
	items, err = parseInstalledPackages(context.Background(), maximumDuplicates, MaxPackageRecords)
	if err != nil || len(items) != 1 {
		t.Fatalf("maximum records items=%d err=%v", len(items), err)
	}
	maximumDuplicates = append(maximumDuplicates, []byte("nginx\tamd64\t1\n")...)
	if _, err := parseInstalledPackages(context.Background(), maximumDuplicates, MaxPackageRecords); !errors.Is(err, ErrMalformed) {
		t.Fatalf("maximum records+1 error=%v", err)
	}

	var maximum strings.Builder
	for index := 0; index < MaxPackageRecords; index++ {
		fmt.Fprintf(&maximum, "p%d\tamd64\t1\n", index)
	}
	// The unique-item bound is expected before the larger total-record maximum.
	if _, err := parseInstalledPackages(context.Background(), []byte(maximum.String()), MaxPackageRecords); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unique item bound error=%v", err)
	}
}

func TestParseInstalledPackagesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := parseInstalledPackages(ctx, []byte("nginx\tamd64\t1\n"), MaxPackageRecords); !errors.Is(err, context.Canceled) {
		t.Fatalf("error=%v", err)
	}
}

func TestParseInstalledPackagesCancellationDuringParsing(t *testing.T) {
	ctx := &cancelAfterChecksContext{Context: context.Background(), remaining: 2}
	_, err := parseInstalledPackages(ctx, []byte("nginx\tamd64\t1\ncurl\tamd64\t1\nlibc6\tamd64\t1\n"), MaxPackageRecords)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error=%v", err)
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

func itemView(items []inventory.Item) []string {
	result := make([]string, 0, len(items))
	for _, item := range items {
		attributes := item.Attributes()
		parts := make([]string, 0, len(attributes))
		for _, attribute := range attributes {
			parts = append(parts, attribute.Name+"="+attribute.Value)
		}
		result = append(result, item.Identity()+"|"+strings.Join(parts, ","))
	}
	return result
}
