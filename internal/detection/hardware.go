package detection

import (
	"bufio"
	"bytes"
	"context"
	"path"
	"strconv"
	"strings"
)

// Hardware describes processor, memory, firmware and attached devices.
type Hardware struct {
	CPUModel   string   `json:"cpu_model"`
	CPUThreads int      `json:"cpu_threads"`
	CPUCores   int      `json:"cpu_cores"`
	CPUFlags   []string `json:"-"`
	MemTotal   uint64   `json:"mem_total"`
	MemAvail   uint64   `json:"mem_available"`
	SwapTotal  uint64   `json:"swap_total"`
	SwapFree   uint64   `json:"swap_free"`
	Vendor     string   `json:"vendor,omitempty"`
	Product    string   `json:"product,omitempty"`
	Board      string   `json:"board,omitempty"`
	Firmware   string   `json:"firmware"`
	PCI        []Device `json:"pci"`
	USB        []Device `json:"usb"`
}

// Device is a PCI or USB device.
type Device struct {
	Slot   string `json:"slot"`
	ID     string `json:"id"`
	Class  string `json:"class,omitempty"`
	Name   string `json:"name"`
	Driver string `json:"driver,omitempty"`
}

var pciClass = map[string]string{"00": "Other", "01": "Storage", "02": "Network", "03": "Display",
	"04": "Multimedia", "05": "Memory", "06": "Bridge", "07": "Communication", "08": "System",
	"09": "Input", "0c": "Serial bus", "0d": "Wireless", "10": "Encryption", "11": "Signal processing",
	"12": "Accelerator"}

func probeHardware(_ context.Context, h *Host) (Hardware, Check) {
	c := Check{Status: OK}
	var w Hardware
	if b, err := h.FS.ReadFile("/proc/cpuinfo"); err != nil {
		c.fail("processor", err)
	} else {
		parseCPU(&w, string(b))
	}
	if w.CPUModel == "" {
		// ARM kernels do not report a model name; device trees do.
		w.CPUModel = strings.Trim(h.FS.ReadString("/proc/device-tree/model"), "\x00")
	}
	if b, err := h.FS.ReadFile("/proc/meminfo"); err != nil {
		c.fail("memory", err)
	} else {
		mem := map[string]uint64{}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				n, _ := strconv.ParseUint(f[1], 10, 64)
				mem[strings.TrimSuffix(f[0], ":")] = n << 10
			}
		}
		w.MemTotal, w.MemAvail = mem["MemTotal"], mem["MemAvailable"]
		w.SwapTotal, w.SwapFree = mem["SwapTotal"], mem["SwapFree"]
	}
	dmi := func(n string) string { return h.FS.ReadString("/sys/class/dmi/id/" + n) }
	w.Vendor, w.Product = dmi("sys_vendor"), dmi("product_name")
	w.Board = strings.TrimSpace(dmi("board_vendor") + " " + dmi("board_name"))
	w.Firmware = "BIOS or other"
	if h.FS.Exists("/sys/firmware/efi") {
		w.Firmware = "UEFI"
	}

	ids := map[string]bool{}
	for _, d := range h.FS.Glob("/sys/bus/pci/devices/*") {
		u := keyValues(h.FS.ReadString(d + "/uevent"))
		cls := strings.TrimPrefix(h.FS.ReadString(d+"/class"), "0x")
		dev := Device{Slot: path.Base(d), ID: strings.ToLower(u["PCI_ID"]), Driver: u["DRIVER"]}
		if len(cls) >= 2 {
			if dev.Class = pciClass[cls[:2]]; dev.Class == "" {
				dev.Class = "Class " + cls[:2]
			}
		}
		ids[dev.ID] = true
		w.PCI = append(w.PCI, dev)
	}
	if b, err := h.FS.ReadFile("/usr/share/misc/pci.ids"); err == nil {
		names := pciNames(b, ids)
		for i := range w.PCI {
			w.PCI[i].Name = names[w.PCI[i].ID]
		}
	} else if len(w.PCI) > 0 {
		c.note("device names need the pci.ids database (package pci.ids)")
	}
	for _, d := range h.FS.Glob("/sys/bus/usb/devices/*") {
		vendor := h.FS.ReadString(d + "/idVendor")
		if vendor == "" {
			continue // an interface, not a device
		}
		w.USB = append(w.USB, Device{Slot: path.Base(d), ID: vendor + ":" + h.FS.ReadString(d+"/idProduct"),
			Name: strings.TrimSpace(h.FS.ReadString(d+"/manufacturer") + " " + h.FS.ReadString(d+"/product"))})
	}
	return w, c
}

func parseCPU(w *Hardware, s string) {
	cores := map[string]bool{}
	phys := ""
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "processor":
			w.CPUThreads++
		case "model name":
			w.CPUModel = v
		case "physical id":
			phys = v
		case "core id":
			cores[phys+"/"+v] = true
		case "flags", "Features":
			if w.CPUFlags == nil {
				w.CPUFlags = strings.Fields(v)
			}
		}
	}
	w.CPUCores = len(cores)
}

// pciNames looks up the wanted vendor:device pairs in a pci.ids database.
func pciNames(db []byte, want map[string]bool) map[string]string {
	out := map[string]string{}
	var vid, vname string
	sc := bufio.NewScanner(bytes.NewReader(db))
	for sc.Scan() {
		l := sc.Text()
		switch {
		case l == "" || l[0] == '#' || strings.HasPrefix(l, "\t\t"):
		case strings.HasPrefix(l, "C "):
			return out // device classes follow the vendors
		case l[0] == '\t':
			if id, name, ok := strings.Cut(l[1:], "  "); ok && want[vid+":"+id] {
				out[vid+":"+id] = vname + " " + name
			}
		default:
			vid, vname, _ = strings.Cut(l, "  ")
		}
	}
	return out
}
