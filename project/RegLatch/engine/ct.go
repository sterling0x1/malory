package engine

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// CT import intentionally supports only simple numeric address/value records.
// Auto Assembler scripts are never executed.
type ctTable struct {
	Entries []ctEntry `xml:"CheatEntries>CheatEntry"`
}
type ctEntry struct {
	Description  string    `xml:"Description"`
	VariableType string    `xml:"VariableType"`
	Address      string    `xml:"Address"`
	Offset       []string  `xml:"Offsets>Offset"`
	Entries      []ctEntry `xml:"CheatEntries>CheatEntry"`
}
type ImportReport struct {
	Imported int      `json:"imported"`
	Skipped  int      `json:"skipped"`
	Warnings []string `json:"warnings"`
}

func (ct *ImportReport) Warn(msg string) {
	ct.Skipped++
	if len(ct.Warnings) < 25 {
		ct.Warnings = append(ct.Warnings, msg)
	}
}
func parseCtNumber(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty address")
	}
	if strings.ContainsAny(s, "\"+[]*") {
		return 0, errors.New("module expressions unsupported")
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	if strings.HasPrefix(s, "$") {
		return strconv.ParseUint(s[1:], 16, 64)
	}
	// CE addresses are normally hexadecimal even without a 0x prefix.
	return strconv.ParseUint(s, 16, 64)
}
func ctType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "byte":
		return "u8"
	case "2 bytes":
		return "i16"
	case "4 bytes":
		return "i32"
	case "8 bytes":
		return "i64"
	case "float":
		return "f32"
	case "double":
		return "f64"
	}
	return ""
}
func (c *Cheats) ImportCT(path string) (ImportReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return ImportReport{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ImportReport{}, err
	}
	if st.Size() > 2<<20 {
		return ImportReport{}, errors.New("CT file exceeds 2 MiB")
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return ImportReport{}, err
	}
	var table ctTable
	if err = xml.Unmarshal(b, &table); err != nil {
		return ImportReport{}, err
	}
	report := ImportReport{Warnings: []string{}}
	idx := 0
	var walk func([]ctEntry)
	walk = func(entries []ctEntry) {
		for _, v := range entries {
			idx++
			if len(v.Entries) > 0 {
				walk(v.Entries)
				continue
			}
			kind := ctType(v.VariableType)
			if kind == "" {
				report.Warn(fmt.Sprintf("entry %d: unsupported type %q", idx, v.VariableType))
				continue
			}
			addr, err := parseCtNumber(v.Address)
			if err != nil {
				report.Warn(fmt.Sprintf("entry %d: %s", idx, err))
				continue
			}
			if len(v.Offset) > 0 {
				report.Warn(fmt.Sprintf("entry %d: pointer record requires manual conversion", idx))
				continue
			}
			name := strings.Trim(v.Description, "\" ")
			if name == "" {
				name = "CT entry"
			}
			cheat := Cheat{ID: fmt.Sprintf("ct-%d", idx), Name: name, Address: addr, Type: kind, Value: "0", Freeze: false}
			if err = c.Set(cheat); err != nil {
				report.Warn(fmt.Sprintf("entry %d: %s", idx, err))
				continue
			}
			report.Imported++
		}
	}
	walk(table.Entries)
	return report, nil
}
