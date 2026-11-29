package app

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParseScanPorts(t *testing.T) {
	got, err := parseScanPorts("22, 443,8729,443")
	if err != nil { t.Fatal(err) }
	want := []int{22,443,8729}
	if !reflect.DeepEqual(got,want) { t.Fatalf("got %v, want %v",got,want) }
}

func TestParseScanPortsRejectsInvalid(t *testing.T) {
	for _, input := range []string{"abc","0","65536","22,abc"} {
		if _,err:=parseScanPorts(input); err==nil { t.Errorf("expected %q to fail",input) }
	}
}

func TestLastIPv4(t *testing.T) {
	p:=netip.MustParsePrefix("192.168.12.0/24")
	got:=lastIPv4(p)
	want:=netip.MustParseAddr("192.168.12.255")
	if got!=want { t.Fatalf("got %s, want %s",got,want) }
}
