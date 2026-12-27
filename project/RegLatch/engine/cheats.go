package engine

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Cheat struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Address    uint64 `json:"-"`
	AddressHex string `json:"address"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	Freeze     bool   `json:"freeze"`
}
type Cheats struct {
	mu      sync.Mutex
	entries map[string]Cheat
	pid     int
	stop    chan struct{}
	done    chan struct{}
	start   string
}

func NewCheats() *Cheats { return &Cheats{entries: map[string]Cheat{}} }
func Size(kind string) int {
	switch kind {
	case "i8", "u8":
		return 1
	case "i16", "u16":
		return 2
	case "i32", "u32", "f32":
		return 4
	case "i64", "u64", "f64":
		return 8
	}
	return 0
}

// Decimal is the default even for values with leading zeros; explicit 0x is hex.
func numericBase(input string) int {
	cleaned := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(input), "-"), "+")
	if strings.HasPrefix(strings.ToLower(cleaned), "0x") {
		return 0
	}
	return 10
}
func Encode(kind, value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	n := Size(kind)
	if n == 0 {
		return nil, errors.New("unsupported type")
	}
	b := make([]byte, n)
	if strings.HasPrefix(kind, "f") {
		f, err := strconv.ParseFloat(value, n*8)
		if err != nil {
			return nil, err
		}
		if n == 4 {
			binary.LittleEndian.PutUint32(b, math.Float32bits(float32(f)))
		} else {
			binary.LittleEndian.PutUint64(b, math.Float64bits(f))
		}
		return b, nil
	}
	if strings.HasPrefix(kind, "i") {
		i, err := strconv.ParseInt(value, numericBase(value), n*8)
		if err != nil {
			return nil, err
		}
		switch n {
		case 1:
			b[0] = byte(i)
		case 2:
			binary.LittleEndian.PutUint16(b, uint16(i))
		case 4:
			binary.LittleEndian.PutUint32(b, uint32(i))
		case 8:
			binary.LittleEndian.PutUint64(b, uint64(i))
		}
		return b, nil
	}
	u, err := strconv.ParseUint(value, numericBase(value), n*8)
	if err != nil {
		return nil, err
	}
	switch n {
	case 1:
		b[0] = byte(u)
	case 2:
		binary.LittleEndian.PutUint16(b, uint16(u))
	case 4:
		binary.LittleEndian.PutUint32(b, uint32(u))
	case 8:
		binary.LittleEndian.PutUint64(b, u)
	}
	return b, nil
}
func Decode(kind string, b []byte) (string, error) {
	n := Size(kind)
	if len(b) < n || n == 0 {
		return "", errors.New("invalid decode data")
	}
	var u uint64
	switch n {
	case 1:
		u = uint64(b[0])
	case 2:
		u = uint64(binary.LittleEndian.Uint16(b))
	case 4:
		u = uint64(binary.LittleEndian.Uint32(b))
	case 8:
		u = binary.LittleEndian.Uint64(b)
	}
	if kind == "f32" {
		return strconv.FormatFloat(float64(math.Float32frombits(uint32(u))), 'g', -1, 32), nil
	}
	if kind == "f64" {
		return strconv.FormatFloat(math.Float64frombits(u), 'g', -1, 64), nil
	}
	if strings.HasPrefix(kind, "i") {
		switch n {
		case 1:
			return fmt.Sprint(int8(u)), nil
		case 2:
			return fmt.Sprint(int16(u)), nil
		case 4:
			return fmt.Sprint(int32(u)), nil
		case 8:
			return fmt.Sprint(int64(u)), nil
		}
	}
	return fmt.Sprint(u), nil
}
func (c *Cheats) Set(v Cheat) error {
	if v.AddressHex != "" {
		addr, err := strconv.ParseUint(v.AddressHex, 0, 64)
		if err != nil {
			return err
		}
		v.Address = addr
	} else {
		v.AddressHex = fmt.Sprintf("0x%X", v.Address)
	}
	if v.ID == "" || Size(v.Type) == 0 {
		return errors.New("invalid cheat")
	}
	if _, err := Encode(v.Type, v.Value); err != nil {
		return err
	}
	c.mu.Lock()
	c.entries[v.ID] = v
	c.mu.Unlock()
	return nil
}
func (c *Cheats) List() []Cheat {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []Cheat{}
	for _, v := range c.entries {
		out = append(out, v)
	}
	return out
}
func (c *Cheats) Delete(id string) { c.mu.Lock(); delete(c.entries, id); c.mu.Unlock() }
func (c *Cheats) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stop != nil
}
func (c *Cheats) Stop() {
	c.mu.Lock()
	if c.stop != nil {
		close(c.stop)
		done := c.done
		c.stop = nil
		c.mu.Unlock()
		<-done
		return
	}
	c.mu.Unlock()
}
func (c *Cheats) Start(pid int) error {
	c.Stop()
	start, err := ProcStart(pid)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.pid = pid
	c.start = start
	c.stop = make(chan struct{})
	c.done = make(chan struct{})
	stop, done := c.stop, c.done
	c.mu.Unlock()
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				current, err := ProcStart(pid)
				if err != nil || current != start {
					return
				}
				c.mu.Lock()
				items := make([]Cheat, 0, len(c.entries))
				for _, v := range c.entries {
					if v.Freeze {
						items = append(items, v)
					}
				}
				c.mu.Unlock()
				for _, v := range items {
					b, err := Encode(v.Type, v.Value)
					if err == nil {
						_ = Write(pid, v.Address, b)
					}
				}
			}
		}
	}()
	return nil
}
func (c *Cheats) Save(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("profile path must be absolute")
	}
	data, err := json.MarshalIndent(c.List(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
func (c *Cheats) Load(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("profile path must be absolute")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var arr []Cheat
	if err = json.Unmarshal(b, &arr); err != nil {
		return err
	}
	newItems := map[string]Cheat{}
	for _, v := range arr {
		if v.ID == "" {
			return errors.New("invalid id")
		}
		if _, err = Encode(v.Type, v.Value); err != nil {
			return err
		}
		v.Freeze = false
		if v.AddressHex == "" {
			return errors.New("profile missing address")
		}
		addr, err := strconv.ParseUint(v.AddressHex, 0, 64)
		if err != nil {
			return err
		}
		v.Address = addr
		newItems[v.ID] = v
	}
	c.mu.Lock()
	c.entries = newItems
	c.mu.Unlock()
	return nil
}
