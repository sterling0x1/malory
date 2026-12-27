package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCTImport(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.ct")
	content := `<?xml version="1.0"?><CheatTable><CheatEntries>
 <CheatEntry><Description>"HP"</Description><VariableType>4 Bytes</VariableType><Address>7FFAAABBCC00</Address></CheatEntry>
 <CheatEntry><Description>"Unsupported AA"</Description><VariableType>Auto Assembler Script</VariableType><Address>0</Address></CheatEntry>
 </CheatEntries></CheatTable>`
	if err := os.WriteFile(f, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	c := NewCheats()
	report, err := c.ImportCT(f)
	if err != nil {
		t.Fatal(err)
	}
	if report.Imported != 1 || report.Skipped != 1 {
		t.Fatalf("report %+v", report)
	}
	list := c.List()
	if len(list) != 1 || list[0].AddressHex != "0x7FFAAABBCC00" {
		t.Fatalf("list %+v", list)
	}
}
func TestProfileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "saved.json")
	c := NewCheats()
	if err := c.Set(Cheat{ID: "hp", Name: "HP", AddressHex: "0x7FFFAABBCCDD", Type: "i32", Value: "100", Freeze: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	c2 := NewCheats()
	if err := c2.Load(p); err != nil {
		t.Fatal(err)
	}
	list := c2.List()
	if len(list) != 1 || list[0].Freeze || list[0].AddressHex != "0x7FFFAABBCCDD" || list[0].Address != 0x7FFFAABBCCDD {
		t.Fatalf("roundtrip %+v", list)
	}
}
