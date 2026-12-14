package app_test

import (
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/virt"
	"github.com/germanloera/dast/tests/fixtures"
)

func TestVirtScreens(t *testing.T) {
	next := virt.Config{Type: "kvm", Arch: "x86_64", Model: "pc-q35-10.0", CPUs: 4, MaxCPUs: 4, Memory: 2 << 30, Max: 2 << 30, Balloon: true, Firmware: virt.UEFI, Serial: true,
		Disks: []virt.Disk{{Target: "vda", Device: "disk", Type: "file", Path: "/p/web.qcow2", Size: 20 << 30, Used: 1 << 30}, {Target: "vdb", Device: "disk", Type: "file", Path: "/p/seed.iso", ReadOnly: true, Seed: true, Size: -1, Used: -1}},
		NICs:  []virt.NIC{{MAC: "52:54:00:00:00:01", Type: "network", Source: "default", Model: "virtio"}}, Displays: []virt.Display{{Type: "vnc", Listen: "127.0.0.1", Port: -1}}}
	now := next
	now.CPUs, now.MaxCPUs = 2, 2
	now.Displays = []virt.Display{{Type: "vnc", Listen: "127.0.0.1", Port: 5900}}
	web := virt.Machine{UUID: "u1", Name: "web", State: virt.Running, Persistent: true, Next: next, Now: &now, Use: &virt.Usage{Resident: 1 << 30}}
	off := virt.Machine{UUID: "u2", Name: "old", State: virt.Off, Persistent: true, Next: next}
	v := virt.View{Asked: true, Version: "11.3", Daemon: virt.Daemon{Units: []string{"libvirtd.service"}, Active: "active", Startup: "enabled"},
		Parts:    []virt.Part{{Package: "qemu-utils", Version: "1"}, {Package: "libvirt-clients", Version: "1"}},
		Host:     virt.Host{Arch: "x86_64", CPUs: []int{0, 1, 2, 3}, KVM: true, Technology: "VT-x", Emulator: "/usr/bin/qemu-system-x86_64", Memory: 8 << 30, Available: 6 << 30, TPM: true, Firmware: []virt.Firmware{{Code: "/c", Vars: "/v"}}},
		Machines: []virt.Machine{off, web}, Pools: []virt.Pool{{UUID: "p", Name: "default", Type: virt.DirPool, Path: "/p", Active: true, Persistent: true, Available: 50 << 30, Capacity: 99 << 30}},
		Networks: []virt.Network{{UUID: "n", Name: "default", Kind: virt.NAT, Active: true, Persistent: true, Subnets: []string{"192.168.122.0/24"}}}, Others: []virt.Other{{User: "ana", Name: "hers"}}}
	reg := operation.Registry{}
	for name, out := range map[string]any{virt.ViewID: v, virt.DetailsID: virt.Details{Machine: web, CPU: 12, Notes: []string{"evil\x1b]0;title\x07"}}, virt.FreeID: virt.Suggestion{Subnet: "192.168.150.0/24", Bridges: []virt.Bridge{{Name: "br0"}}},
		virt.VolumesID: []virt.Volume{{Name: "web.qcow2", Path: "/p/web.qcow2", Format: "qcow2", Size: 20 << 30, Used: 1 << 30, Users: []string{"web"}}}, virt.BackupsID: []virt.Saved{{Dir: "/b/web-1", Name: "web"}},
		virt.ActionID: nil, virt.CreateID: nil, virt.EditID: nil, virt.DiskID: nil, virt.NICID: nil, virt.NetworkID: nil, virt.DeleteID: nil, virt.InstallID: nil, virt.DownloadID: nil, virt.RestoreID: nil} {
		reg[name] = func(b []byte) (operation.Operation, error) { return canned{name, out, string(b)}, nil }
	}
	ask := func(lines ...string) string {
		return asking(t, reg, answers{}, fixtures.Tree{}, append([]string{menu("Virtualization")}, lines...)...)
	}
	// params are what the last plan was made from.
	params := func(out string, want ...string) {
		t.Helper()
		i := strings.LastIndex(out, "PARAMS ")
		if i < 0 {
			t.Fatal(out)
		}
		got := strings.Join(strings.Fields(out[i:]), "")
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("missing %s in %s", w, got)
			}
		}
	}

	expect(t, ask("0"), "libvirt 11.3 runs", "hers of ana", "Machines", "2, 1 of them running", "Create a machine", "Networks", "Storage pools", "Install more")
	out := ask("1", "2", "1", "", "0", "0", "0")
	expect(t, out, "web", "running", "Changes that wait for its next start: processors", "2 now, 4 after the next start", "12 % of one processor", "data for the first start")
	if strings.Contains(out, "\x1b]0") {
		t.Error("control sequences reach the terminal")
	}
	// The address of the screen leads through SSH.
	expect(t, ask("1", "2", "3", "", "0", "0", "0"), "127.0.0.1, port 5900", "ssh -N -L 5900:127.0.0.1:5900", "only from this computer")
	// The present order: details, console, screen, shut down, restart, pause, off.
	params(ask("1", "2", "7", "no", "0", "0", "0"), `"uuid":"u1"`, `"action":"off"`)
	params(ask("1", "1", "2", "no", "0", "0", "0"), `"uuid":"u2"`, `"action":"start"`)
	// Deleting keeps the disks unless they are marked.
	del := func(marks ...string) string {
		out := ask("1", "1", "0", "0", "0")
		lines := strings.Split(out, "\n")
		for _, l := range lines {
			if f := strings.Fields(l); len(f) > 1 && f[1] == "Delete" {
				return ask(append(append([]string{"1", "1", strings.TrimSuffix(f[0], ".")}, marks...), "no", "0", "0", "0")...)
			}
		}
		t.Fatal("no entry Delete in\n" + out)
		return ""
	}
	out = del("")
	expect(t, out, "Nothing is marked", "/p/web.qcow2")
	params(out, `{"uuid":"u2"}`)

	// The wizard with usual values, then with more.
	out = ask("2", "1", "1", "shop", "2", "1G", "network default", "default", "10G", "/p/debian.iso", "1", "no", "0", "0")
	expect(t, out, "Which system", "start from", "this computer has 4", "shop")
	params(out, `"name":"shop"`, `"count":2`, `"size":1073741824`, `"pool":"default","name":"shop.qcow2","size":10737418240,"format":"qcow2"`, `"iso":"/p/debian.iso"`, `"firmware":"uefi"`, `"network":"default"`, `"screen":{"type":"vnc"}`, `"serial":true`, `"boot":["disk","cdrom"]`, `"start":true`)
	out = ask("2", "1", "1", "web", "shop", "2", "1G", "bridge br0", "default", "10G", "/p/debian.iso", "2", "4", "4", "2", "2", "1", "0-3", "similar", "1", "no", "0", "0")
	expect(t, out, "already a machine with this name")
	params(out, `"count":4,"max":4,"sockets":2,"cores":2,"threads":1,"pin":"0-3","model":"host-model"`, `"bridge":"br0"`)
	// A password for cloud-init leaves the screen only scrambled.
	out = ask("2", "1", "2", "cloudy", "1", "1G", "none", "default", "10G", "/p/cloud.qcow2", "cloudy", "ana", "none", "geheim-77", "geheim-77", "1", "no", "0", "0")
	params(out, `"from":"/p/cloud.qcow2"`, `"user":"ana"`, `"hash":"$6$`)
	if strings.Contains(out, "geheim-77") {
		t.Error("the password is shown")
	}

	params(ask("3", "2", "2", "lab", "10.9.0.0/24", "", "", "", "no", "0", "0"), `"kind":"isolated"`, `"subnet":"10.9.0.0/24"`, `"from":"10.9.0.128","to":"10.9.0.254"`)
	expect(t, ask("4", "1", "1", "0", "0", "0"), "directory /p", "used by web")
	params(ask("4", "1", "4", "https://example.org/a/b.qcow2", strings.Repeat("a", 64), "", "no", "0", "0", "0"), `"name":"b.qcow2"`, `"pool":"default"`)
	params(ask("5", "1", "1", "web-9", "default", "", "no", "0", "0", "0"), `"dir":"/b/web-1"`, `"name":"web-9"`)

	reg[virt.ViewID] = func([]byte) (operation.Operation, error) {
		return canned{virt.ViewID, virt.View{Host: virt.Host{Arch: "x86_64", Inside: "kvm"}}, ""}, nil
	}
	expect(t, ask("0"), "virtual machine (kvm)", "not installed", "Install virtualization")
}
