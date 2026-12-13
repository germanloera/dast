//go:build vmtest && docker

package vm

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
	"github.com/germanloera/dast/internal/services"
)

// Nothing in these tests comes from a public registry. The images are made of
// the distribution's busybox, and its docker-registry hands them out.
const (
	registry = "127.0.0.1:5000"
	web      = registry + "/web:1"
	secret   = "Geheim-7431-xyz"
	// pattern finds it without containing it: the journal keeps the command
	// lines of those who write to it, also of this search.
	pattern = "Geheim-7431-xy[z]"
)

func TestDocker(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range images[:2] {
		t.Run(img.name, func(t *testing.T) {
			t.Parallel()
			m := boot(t, img)
			m.copy(bin, "/usr/local/bin/dast", "755")
			for _, s := range []struct {
				name string
				run  func(*machine)
			}{
				{"installation", dockerInstall}, {"settings", dockerSettings}, {"images", dockerImages}, {"containers", dockerContainers}, {"secrets", dockerSecrets},
				{"messages", dockerMessages}, {"failures", dockerFailures}, {"storage", dockerStorage}, {"daemon", dockerDaemon}, {"compose", dockerCompose},
				{"firewall", dockerFirewall}, {"audit", dockerAudit}, {"restart of the computer", dockerReboot}, {"removal", dockerRemoval},
			} {
				t.Run(s.name, func(t *testing.T) {
					c := *m
					c.t = t
					s.run(&c)
				})
			}
		})
	}
}

func (m *machine) docker() (v docker.View) {
	m.t.Helper()
	if err := json.Unmarshal(m.want(docker.ViewID, docker.ViewParams{}, operation.Done).Data, &v); err != nil {
		m.t.Fatal(err)
	}
	return
}

// ctr finds a container by its name.
func (m *machine) ctr(name string) docker.Container {
	m.t.Helper()
	v := m.docker()
	i := slices.IndexFunc(v.Containers, func(c docker.Container) bool { return c.Name == name })
	if i < 0 {
		m.t.Fatalf("no container %s", name)
	}
	return v.Containers[i]
}

func (m *machine) act(name, action string, s operation.Status) operation.Outcome {
	m.t.Helper()
	return m.want(docker.ActionID, docker.ActionParams{ID: m.ctr(name).ID, Action: action}, s)
}

// gives compares the output of a command, without the spaces around it.
func (m *machine) gives(script, want string) {
	m.t.Helper()
	if got := strings.TrimSpace(m.sh("root", script)); got != want {
		m.t.Errorf("%s\ngives %q, want %q", script, got, want)
	}
}

// planText is everything a person sees of a plan.
func (m *machine) planText(id string, params any) (string, *operation.Plan) {
	m.t.Helper()
	_, r := m.plan(id, params)
	if r.Plan == nil {
		m.t.Fatalf("%s %+v: %s", id, params, r.Error)
	}
	b, _ := json.Marshal(r.Plan)
	return string(b), r.Plan
}

func (m *machine) contains(s string, want ...string) {
	m.t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			m.t.Errorf("missing %q in:\n%s", w, s)
		}
	}
}

const makeImages = `exec 2>&1
python3 - <<'E'
import re
p='/etc/docker/registry/config.yml'
s=open(p).read()
s=re.sub(r'auth:\n  htpasswd:\n(    .*\n)+','',s).replace('addr: :5000','addr: 127.0.0.1:5000')
open(p,'w').write(s)
E
systemctl restart docker-registry; sleep 2
mkdir -p /root/img/bin /root/img/www /root/img/tmp /root/img/data /root/img/etc; cp $(command -v busybox) /root/img/bin/busybox
for a in sh httpd sleep cat ls echo nc wget date env touch id ps dd yes true false kill mount; do ln -sf busybox /root/img/bin/$a; done
echo root:x:0:0:root:/:/bin/sh > /root/img/etc/passwd
mk() { tar -C /root/img -c . | docker import --change 'CMD ["httpd","-f","-p","8080","-h","/www"]' --change 'EXPOSE 8080' "${@:2}" - $1 >/dev/null; docker push -q $1; docker rmi $1 >/dev/null; }
R=127.0.0.1:5000
echo one > /root/img/www/index.html; mk $R/web:1 --change 'VOLUME /data'
echo one > /root/img/www/index.html; mk $R/app:latest
docker images -aq`

func dockerInstall(m *machine) {
	m.sh("root", `systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
export DEBIAN_FRONTEND=noninteractive
apt-get -qq -o DPkg::Lock::Timeout=120 update; apt-get -qq -y install docker-registry busybox-static jq curl python3 >/dev/null 2>&1`)
	if v := m.docker(); v.Known || len(v.Parts) > 0 {
		m.t.Fatalf("Docker is there already: %+v", v)
	}
	m.refused(docker.ActionID, docker.ActionParams{ID: strings.Repeat("a", 64), Action: docker.Stop}, "not installed")

	// A network of libvirt that is switched off. The kernel knows nothing
	// about it, so Docker would take its addresses.
	m.sh("root", `mkdir -p /etc/libvirt/qemu/networks
echo "<network><name>lab</name><ip address='172.18.5.1' netmask='255.255.255.0'/></network>" > /etc/libvirt/qemu/networks/lab.xml`)
	text, _ := m.planText(docker.InstallID, docker.InstallParams{Compose: true})
	m.contains(text, "docker.io", "compose", "libvirt network lab", "/etc/docker/daemon.json", "nobody to the group docker")
	m.want(docker.InstallID, docker.InstallParams{Compose: true}, operation.Done)
	v := m.docker()
	if v.Engine == nil || !v.Has("engine") || !v.Has("program") && !strings.Contains(m.sh("root", "cat /etc/os-release"), "ubuntu") || !v.Has("compose") || v.Origin != "the distribution" || len(v.Members) > 0 || len(v.TCP) > 0 || v.SocketMode != "0660 docker" {
		m.t.Fatalf("%+v", v)
	}
	m.t.Logf("Docker %s, interface %s, storage %s", v.Engine.Version, v.Engine.API, v.Engine.Storage)
	m.sh("root", "docker info >/dev/null; docker compose version")
	if slices.ContainsFunc(v.Settings.Pools, func(p docker.Pool) bool { return strings.HasPrefix(p.Base, "172.18.") }) || len(v.Settings.Pools) < 10 {
		m.t.Errorf("pools: %+v", v.Settings.Pools)
	}
	m.t.Log(m.sh("root", makeImages))
	m.refused(docker.InstallID, docker.InstallParams{Compose: true}, "installed already")
}

func dockerSettings(m *machine) {
	v := m.docker()
	s := docker.Settings{LogSize: 5, LogFiles: 2, Pools: v.Settings.Pools}
	m.sh("root", `jq '. + {"labels": ["site=lab"]}' /etc/docker/daemon.json > /root/d && cat /root/d > /etc/docker/daemon.json`)
	m.want(docker.SettingsID, s, operation.Done)
	m.gives(`jq -c '[."log-opts", .labels]' /etc/docker/daemon.json`, `[{"max-file":"2","max-size":"5m"},["site=lab"]]`)
	m.gives(`docker info --format '{{.Labels}}'`, "[site=lab]")

	// Docker refuses to start with the next change.
	before := m.sh("root", "sha256sum /etc/docker/daemon.json")
	m.sh("root", `mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q 7m /etc/docker/daemon.json"\n' > /etc/systemd/system/docker.service.d/t.conf; systemctl daemon-reload`)
	s.LogSize = 7
	o := m.want(docker.SettingsID, s, operation.RolledBack)
	m.t.Logf("%s", o.Error)
	m.gives("sha256sum /etc/docker/daemon.json", strings.TrimSpace(before))
	m.sh("root", "docker info >/dev/null; rm -r /etc/systemd/system/docker.service.d; systemctl daemon-reload")

	// A setting that Docker does not know is found before anything changes.
	m.sh("root", `cp /etc/docker/daemon.json /root/d; jq '. + {"nonsense": 1}' /root/d > /etc/docker/daemon.json`)
	m.want(docker.SettingsID, s, operation.RolledBack)
	m.gives("docker info --format '{{.Labels}}'", "[site=lab]")
	m.sh("root", `echo '{"debug": false' > /etc/docker/daemon.json`)
	m.refused(docker.SettingsID, s, "cannot be understood")
	m.sh("root", "cat /root/d > /etc/docker/daemon.json")

	// Ranges that something uses.
	s.LogSize = 5
	for base, why := range map[string]string{"172.18.0.0/16": "libvirt network lab", "10.0.2.0/24": "belongs to"} {
		bad := s
		bad.Pools = []docker.Pool{{Base: base, Size: 24}}
		m.refused(docker.SettingsID, bad, why)
	}
}

func dockerImages(m *machine) {
	text, _ := m.planText(docker.PullID, docker.ImageParams{Name: web})
	m.contains(text, web, "registry "+registry)
	text, _ = m.planText(docker.PullID, docker.ImageParams{Name: "debian"})
	m.contains(text, "docker.io/library/debian:latest", "Docker Hub", "latest is whatever")
	var d docker.ImageDetails
	if err := json.Unmarshal(m.want(docker.PullID, docker.ImageParams{Name: web}, operation.Done).Data, &d); err != nil || len(d.Digests) == 0 {
		m.t.Fatalf("%+v %v", d, err)
	}
	m.contains(m.sh("root", "cat /root/helper.err"), "Downloading "+web)
	o := m.want(docker.PullID, docker.ImageParams{Name: registry + "/nothing:1"}, operation.RolledBack)
	m.t.Logf("%s", o.Error)

	// A name that moves to a newer image leaves the old one without a name.
	app := registry + "/app:latest"
	m.want(docker.PullID, docker.ImageParams{Name: app}, operation.Done)
	old := strings.TrimSpace(m.sh("root", "docker image inspect "+app+" -f '{{.Id}}'"))
	m.sh("root", `exec 2>&1
echo two > /root/img/www/index.html
tar -C /root/img -c . | docker import --change 'CMD ["httpd","-f","-p","8080","-h","/www"]' - 127.0.0.1:5000/new:1 >/dev/null
docker tag 127.0.0.1:5000/new:1 127.0.0.1:5000/app:2; docker push -q 127.0.0.1:5000/app:2; docker rmi 127.0.0.1:5000/app:2 127.0.0.1:5000/new:1 >/dev/null
D=$(curl -sI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json' http://127.0.0.1:5000/v2/app/manifests/2 | tr -d '\r' | awk 'tolower($1)=="content-type:"{print $2}')
curl -s -H "Accept: $D" http://127.0.0.1:5000/v2/app/manifests/2 > /root/manifest
curl -s -X PUT -H "Content-Type: $D" --data-binary @/root/manifest http://127.0.0.1:5000/v2/app/manifests/latest`)
	text, _ = m.planText(docker.PullID, docker.ImageParams{Name: app})
	m.contains(text, "loses this name")
	m.want(docker.PullID, docker.ImageParams{Name: app}, operation.Done)
	if now := strings.TrimSpace(m.sh("root", "docker image inspect "+app+" -f '{{.Id}}'")); now == old {
		m.t.Error("the newer image did not arrive")
	}
	v := m.docker()
	if !slices.ContainsFunc(v.Images, func(i docker.Image) bool { return i.ID == old && len(i.Names) == 0 }) {
		m.t.Fatalf("the old image is not listed without a name: %+v", v.Images)
	}

	// Removal: a name more, the last name, a used image, one without a name.
	m.sh("root", "docker tag "+app+" "+registry+"/app:other; docker create --name user "+app+" >/dev/null")
	m.refused(docker.ImagesID, docker.ImagesParams{Refs: []string{app}}, "user")
	m.sh("root", "docker rm user >/dev/null")
	if _, p := m.planText(docker.ImagesID, docker.ImagesParams{Refs: []string{registry + "/app:other"}}); p.Phrase != "" {
		m.t.Errorf("a name asks for %q", p.Phrase)
	}
	m.want(docker.ImagesID, docker.ImagesParams{Refs: []string{registry + "/app:other"}}, operation.Done)
	m.sh("root", "docker image inspect "+app+" >/dev/null")
	if _, p := m.planText(docker.ImagesID, docker.ImagesParams{Refs: []string{old, app}}); p.Phrase != "DELETE 2 IMAGES" {
		m.t.Errorf("phrase %q", p.Phrase)
	}
	m.want(docker.ImagesID, docker.ImagesParams{Refs: []string{old, app}}, operation.Done)
	if v := m.docker(); len(v.Images) != 1 {
		m.t.Errorf("images left: %+v", v.Images)
	}
	m.want(docker.PullID, docker.ImageParams{Name: app}, operation.Done)
}

// outside asks a web server from another computer.
func (m *machine) outside(host string, port int) bool {
	out, _ := m.try("root", fmt.Sprintf("ip netns exec n1 curl -s -m 4 http://%s:%d/", host, port))
	return strings.TrimSpace(out) != ""
}

func dockerContainers(m *machine) {
	m.networks()
	m.sh("root", "mkdir -p /srv/share; echo shared > /srv/share/f; chmod 755 /srv/share; ln -sfn /etc /srv/trick; mkdir -p /srv/alias; mount --bind /etc /srv/alias")
	p := docker.CreateParams{Image: web, Name: "shop", Start: true, User: "1000:1000", ReadOnly: true, Memory: 64 << 20, CPUs: 5e8, Restart: "unless-stopped",
		Ports:  []docker.Port{{Proto: "tcp", Container: 8080, Address: "127.0.0.1", Host: 8081}, {Proto: "tcp", Container: 8080, Host: 8082}},
		Places: []docker.Place{{Volume: "shopdata", Target: "/store"}, {Source: "/srv/share", Target: "/share", ReadOnly: true}},
		Env:    []docker.Variable{{Name: "SHOP_PASSWORD", Value: secret}}}
	text, _ := m.planText(docker.CreateID, p)
	m.contains(text, "SHOP_PASSWORD", "this computer", "everybody who can reach this computer", "for /data", "shopdata", "/srv/share")
	if strings.Contains(text, secret) {
		m.t.Error("the plan shows the value")
	}
	m.want(docker.CreateID, p, operation.Done)
	c := m.ctr("shop")
	if c.Status != "running" || len(c.Points) > 0 || len(c.Ports) != 2 || c.User != "1000:1000" || len(c.Anonymous()) != 1 {
		m.t.Errorf("%+v", c)
	}
	// What the kernel says.
	proc := fmt.Sprintf("/proc/%d", c.PID)
	m.gives("awk '/^Uid/{print $2}' "+proc+"/status", "1000")
	m.gives("cat /sys/fs/cgroup$(cut -d: -f3 "+proc+"/cgroup)/memory.max", fmt.Sprint(64<<20))
	m.gives("cat /sys/fs/cgroup$(cut -d: -f3 "+proc+"/cgroup)/cpu.max", "50000 100000")
	m.gives("docker exec shop cat /share/f", "shared")
	for _, f := range []string{"/x", "/share/x"} {
		if out, err := m.try("root", "docker exec shop touch "+f); err == nil {
			m.t.Errorf("%s can be written %s", f, out)
		}
	}
	m.sh("root", "docker exec shop touch /tmp/x")
	// Who reaches the ports.
	m.gives("curl -s http://127.0.0.1:8081/; curl -s http://127.0.0.1:8082/", "one\none")
	if m.outside("10.99.1.1", 8081) {
		m.t.Error("port 8081 can be reached from outside")
	}
	if !m.outside("10.99.1.1", 8082) || !m.outside("[fd99:1::1]", 8082) {
		m.t.Error("port 8082 cannot be reached from outside")
	}
	m.gives("docker inspect shop -f '{{json .HostConfig.LogConfig}}'", `{"Type":"json-file","Config":{"max-file":"2","max-size":"5m"}}`)

	// What is refused.
	for dir, why := range map[string]string{"/etc": "/etc", "/": "leads to", "/var/lib/../../etc/ssh": "/etc", "/srv/trick": "/etc", "/srv/alias": "/etc", "/srv": "/etc", "/run/docker.sock": "/run",
		"/root": "/root", "/home/alice/.ssh": ".ssh", "/home": "/home", "/nowhere": "does not exist", "/proc/1": "/proc"} {
		q := docker.CreateParams{Image: web, Name: "bad", Places: []docker.Place{{Source: dir, Target: "/x"}}}
		m.refused(docker.CreateID, q, why)
	}
	m.sh("root", "docker volume create --driver local -o type=none -o o=bind -o device=/etc evil >/dev/null")
	m.refused(docker.CreateID, docker.CreateParams{Image: web, Name: "bad", Places: []docker.Place{{Volume: "evil", Target: "/x"}}}, "/etc")
	m.sh("root", "docker volume rm evil >/dev/null; umount /srv/alias; rm /srv/trick; rmdir /srv/alias")
	m.refused(docker.CreateID, docker.CreateParams{Image: web, Name: "shop"}, "already")
	m.refused(docker.CreateID, docker.CreateParams{Image: web, Name: "two", Start: true, Ports: p.Ports[1:]}, "uses port 8082")
	m.refused(docker.CreateID, docker.CreateParams{Image: registry + "/none:1", Name: "two"}, "Download it first")

	// Every action, seen from the kernel and the web server.
	answers := func() bool { _, err := m.try("root", "curl -sf -m 3 http://127.0.0.1:8081/"); return err == nil }
	alive := func() bool {
		_, err := m.try("root", fmt.Sprintf("test -e /proc/%d", m.ctr("shop").PID))
		return err == nil && m.ctr("shop").PID > 0
	}
	m.act("shop", docker.Pause, operation.Done)
	m.gives("cat /sys/fs/cgroup$(cut -d: -f3 "+proc+"/cgroup)/cgroup.freeze", "1")
	if answers() {
		m.t.Error("a paused container answers")
	}
	m.act("shop", docker.Resume, operation.Done)
	if !answers() {
		m.t.Error("a resumed container does not answer")
	}
	m.act("shop", docker.Restart, operation.Done)
	if n := m.ctr("shop").PID; n == c.PID || !answers() {
		m.t.Error("no restart")
	}
	m.refused(docker.ActionID, docker.ActionParams{ID: c.ID, Action: docker.Remove}, "Stop it first")
	m.act("shop", docker.Stop, operation.Done)
	if answers() || alive() {
		m.t.Error("still runs after the stop")
	}
	m.act("shop", docker.Start, operation.Done)
	if !answers() {
		m.t.Error("does not answer after the start")
	}
	m.want(docker.RenameID, docker.RenameParams{ID: c.ID, Name: "store"}, operation.Done)
	m.gives("docker inspect store -f '{{.Id}}'", c.ID)
	m.refused(docker.UpdateID, docker.UpdateParams{ID: c.ID, Restart: "no"}, "not remove it")
	m.refused(docker.UpdateID, docker.UpdateParams{ID: c.ID, Restart: "no", Memory: 1 << 20, CPUs: 5e8}, "at least 6 MiB")
	m.want(docker.UpdateID, docker.UpdateParams{ID: c.ID, Restart: "on-failure", Memory: 128 << 20, CPUs: 1e9}, operation.Done)
	m.gives("cat /sys/fs/cgroup$(cut -d: -f3 /proc/"+fmt.Sprint(m.ctr("store").PID)+"/cgroup)/memory.max", fmt.Sprint(128<<20))
	m.gives("docker inspect store -f '{{.HostConfig.RestartPolicy.Name}}'", "on-failure")

	var d docker.Details
	if err := json.Unmarshal(m.want(docker.DetailsID, docker.IDParams{ID: c.ID}, operation.Done).Data, &d); err != nil || d.Usage == nil || d.Usage.Memory == 0 || len(d.Processes) == 0 {
		m.t.Errorf("%+v %v", d, err)
	}

	// Removal keeps the data, and says what is lost.
	m.sh("root", "docker exec -u 0 store sh -c 'echo precious > /store/p; echo loose > /data/l'")
	m.act("store", docker.Stop, operation.Done)
	anon := m.ctr("store").Anonymous()[0].Name
	text, plan := m.planText(docker.ActionID, docker.ActionParams{ID: c.ID, Action: docker.Remove, Volumes: true})
	m.contains(text, "shopdata", "stays", anon[:12], "with all data of /data")
	if plan.Phrase != "store" {
		m.t.Errorf("phrase %q", plan.Phrase)
	}
	m.want(docker.ActionID, docker.ActionParams{ID: c.ID, Action: docker.Remove}, operation.Done)
	m.gives("cat /var/lib/docker/volumes/shopdata/_data/p /var/lib/docker/volumes/"+anon+"/_data/l", "precious\nloose")
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "again", Start: true, Places: []docker.Place{{Volume: "shopdata", Target: "/store"}}}, operation.Done)
	m.gives("docker exec again cat /store/p", "precious")
	second := m.ctr("again").Anonymous()[0].Name
	m.sh("root", "docker exec again touch /inside")
	m.act("again", docker.Stop, operation.Done)
	id := m.ctr("again").ID
	text, _ = m.planText(docker.ActionID, docker.ActionParams{ID: id, Action: docker.Remove})
	m.contains(text, "files changed inside it")
	m.want(docker.ActionID, docker.ActionParams{ID: id, Action: docker.Remove, Volumes: true}, operation.Done)
	m.gives("ls /var/lib/docker/volumes | grep -cE '"+second+"|"+anon+"' || true", "1") // only its own

	// One that deletes itself is lost with a stop.
	m.sh("root", "docker run -d --rm --name gone "+web+" >/dev/null")
	if _, plan := m.planText(docker.ActionID, docker.ActionParams{ID: m.ctr("gone").ID, Action: docker.Stop}); plan.Phrase != "gone" {
		m.t.Errorf("%+v", plan)
	}
	m.act("gone", docker.Stop, operation.Done)
}

// dockerSecrets searches the whole system for the value of a variable.
func dockerSecrets(m *machine) {
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "vault", Start: true, Env: []docker.Variable{{Name: "TOKEN", Value: secret}}}, operation.Done)
	// Errors must not show it either.
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "vault2", Start: true, Command: []string{"/nope"}, Env: []docker.Variable{{Name: "TOKEN", Value: secret}}}, operation.RolledBack)
	id := m.ctr("vault").ID
	b, _ := json.Marshal(m.docker())
	if strings.Contains(string(b), secret) {
		m.t.Error("the view holds the value")
	}
	var s string
	if err := json.Unmarshal(m.want(docker.ValueID, docker.ValueParams{ID: id, Name: "TOKEN"}, operation.Done).Data, &s); err != nil || s != secret {
		m.t.Errorf("value %q %v", s, err)
	}
	// Only Docker and containerd, its other half, keep it for themselves, where
	// other users cannot read it.
	m.sh("root", "grep -q '"+pattern+"' /var/lib/docker/containers/"+id+"/config.v2.json") // the search works
	m.gives(`grep -rl '`+pattern+`' /var /run /etc /home /tmp /root /srv /opt 2>/dev/null | grep -vE '^(/var/lib/docker/containers/`+id+`/config.v2.json|/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db|/run/containerd/io.containerd.runtime.v2.task/moby/`+id+`/config.json)$' || true
su bob -s /bin/sh -c "grep -rl '`+pattern+`' /var /run /etc /home /tmp /srv /opt 2>/dev/null" || true
journalctl --no-pager -q -o export | grep -a '`+pattern+`' || true
for p in /proc/[0-9]*/cmdline; do case $p in /proc/$$/*|/proc/$PPID/*) ;; *) tr '\0' ' ' < $p 2>/dev/null | grep '`+pattern+`';; esac; done || true`, "")

	m.sh("root", `jq '. + {"debug": true}' /etc/docker/daemon.json > /root/d2; cp /etc/docker/daemon.json /root/d; cat /root/d2 > /etc/docker/daemon.json; systemctl reload docker; sleep 2`)
	m.refused(docker.CreateID, docker.CreateParams{Image: web, Name: "loud", Env: []docker.Variable{{Name: "TOKEN", Value: secret}}}, "debug mode")
	m.sh("root", `jq '. + {"debug": false}' /root/d > /etc/docker/daemon.json; systemctl reload docker; sleep 1; cat /root/d > /etc/docker/daemon.json; systemctl reload docker`)
	m.act("vault", docker.Stop, operation.Done)
	m.want(docker.ActionID, docker.ActionParams{ID: id, Action: docker.Remove, Volumes: true}, operation.Done)
}

func dockerMessages(m *machine) {
	m.sh("root", `docker run -d --name talk `+web+` sh -c 'echo first; echo "bad thing" >&2; printf "\033[31mred\033[0m\033]0;title\007 text\n"; n=0; while true; do n=$((n+1)); echo "tick $n"; sleep 1; done' >/dev/null; sleep 3`)
	id := m.ctr("talk").ID
	read := func(p docker.LogParams) (l docker.Log) {
		m.t.Helper()
		p.IDs = []string{id}
		if err := json.Unmarshal(m.want(docker.LogsID, p, operation.Done).Data, &l); err != nil {
			m.t.Fatal(err)
		}
		return
	}
	if l := read(docker.LogParams{}); len(l.Lines) < 4 || l.Lines[0].Text != "first" && l.Lines[1].Text != "first" || !slices.ContainsFunc(l.Lines, func(x docker.LogLine) bool { return x.Text == "red text" }) {
		m.t.Errorf("%+v", l)
	}
	if l := read(docker.LogParams{Errors: true}); len(l.Lines) != 1 || l.Lines[0].Text != "bad thing" || !l.Lines[0].Error {
		m.t.Errorf("%+v", l)
	}
	if l := read(docker.LogParams{Text: "FIRST", Lines: 5}); len(l.Lines) != 1 {
		m.t.Errorf("%+v", l)
	}
	if l := read(docker.LogParams{Lines: 2}); len(l.Lines) != 2 || !strings.HasPrefix(l.Lines[1].Text, "tick") {
		m.t.Errorf("%+v", l)
	}

	// Following, as a person does it: through sudo, ended with Ctrl-C.
	x := m.interactive("alice", "dumb", "dast")
	x.answer("Choice: ", menu("Docker Management"))
	x.answer("assword", password)
	x.answer("Choice: ", "1")
	x.expect("Containers")
	x.expect("talk")
	x.answer("Choice: ", "1")
	x.expect("Container talk")
	x.expect("Messages")
	x.answer("Choice: ", "2")
	x.expect("Follow")
	x.answer("Choice: ", "3")
	x.expect("Ctrl-C ends this")
	x.expect("tick")
	m.sh("root", "docker exec talk sh -c 'echo fresh-line > /proc/1/fd/1'")
	x.expect("fresh-line")
	m.sh("root", "pgrep -f '[_]_helper follow' >/dev/null")
	x.send("\x03")
	x.expect("Container talk")
	m.gives("sleep 1; pgrep -fc '[_]_helper follow' || true", "0")
	// The connection is lost while it shows messages.
	x.answer("Choice: ", "2")
	x.expect("Follow")
	x.answer("Choice: ", "3")
	x.expect("tick")
	x.stop()
	m.gives("for i in $(seq 20); do pgrep -f '[_]_helper follow' >/dev/null || break; sleep 1; done; pgrep -fc '[_]_helper follow' || true", "0")
	m.sh("root", "docker rm -fv talk >/dev/null")
}

func dockerFailures(m *machine) {
	left := func() string {
		return m.sh("root", "docker ps -aq --no-trunc | sort; docker volume ls -q | sort; docker network ls -q | sort; docker images -aq | sort")
	}
	before := left()
	for name, p := range map[string]docker.CreateParams{
		"no such program": {Command: []string{"/nope"}},
		"ends at once":    {Command: []string{"sh", "-c", "exit 3"}},
		"keeps ending":    {Command: []string{"sh", "-c", "exit 3"}, Restart: "always"},
		"taken port":      {Ports: []docker.Port{{Proto: "tcp", Container: 8080, Host: 22}}},
	} {
		p.Image, p.Name, p.Start, p.Places = web, "broken", true, []docker.Place{{Volume: "fresh", Target: "/f"}}
		o := m.want(docker.CreateID, p, operation.RolledBack)
		m.t.Logf("%s: %s", name, o.Error)
		if now := left(); now != before {
			m.t.Errorf("%s left something behind:\n%s\nbefore:\n%s", name, now, before)
		}
	}
	// A volume that was there already stays, even if the container fails.
	m.want(docker.VolumeID, docker.VolumeParams{Action: docker.Create, Name: "fresh"}, operation.Done)
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "broken", Start: true, Command: []string{"/nope"}, Places: []docker.Place{{Volume: "fresh", Target: "/f"}}}, operation.RolledBack)
	m.sh("root", "docker volume inspect fresh >/dev/null; docker volume rm fresh >/dev/null")
	// A job that ends without an error is fine.
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "job", Start: true, Command: []string{"true"}}, operation.Done)
	m.want(docker.ActionID, docker.ActionParams{ID: m.ctr("job").ID, Action: docker.Remove, Volumes: true}, operation.Done)
	// Something changes between the plan and its execution.
	m.sh("root", "docker run -d --name moving "+web+" >/dev/null")
	r, resp := m.plan(docker.ActionID, docker.ActionParams{ID: m.ctr("moving").ID, Action: docker.Stop})
	m.sh("root", "docker rename moving moved")
	r.Action, r.Confirm = "execute", operation.Confirmation{Digest: resp.Plan.Digest()}
	if o := m.call(r).Outcome; o == nil || o.Status != operation.Refused {
		m.t.Errorf("%+v", o)
	}
	m.gives("docker inspect moved -f '{{.State.Status}}'; docker rm -fv moved >/dev/null", "running")
}

func dockerStorage(m *machine) {
	m.want(docker.VolumeID, docker.VolumeParams{Action: docker.Create, Name: "files"}, operation.Done)
	m.refused(docker.VolumeID, docker.VolumeParams{Action: docker.Create, Name: "files"}, "already")
	m.sh("root", "docker create --name holder -v files:/f "+web+" >/dev/null")
	m.refused(docker.VolumeID, docker.VolumeParams{Action: docker.Remove, Name: "files"}, "holder")
	m.sh("root", "docker rm -v holder >/dev/null")
	if _, p := m.planText(docker.VolumeID, docker.VolumeParams{Action: docker.Remove, Name: "files"}); p.Phrase != "files" {
		m.t.Errorf("%+v", p)
	}
	m.want(docker.VolumeID, docker.VolumeParams{Action: docker.Remove, Name: "files"}, operation.Done)
	m.sh("root", "test ! -e /var/lib/docker/volumes/files")

	// Networks
	create := func(name, subnet string) docker.NetworkParams {
		return docker.NetworkParams{Action: docker.Create, Name: name, Subnet: subnet}
	}
	var s docker.Suggestion
	if err := json.Unmarshal(m.want(docker.FreeID, struct{}{}, operation.Done).Data, &s); err != nil || s.Subnet == "" || strings.HasPrefix(s.Subnet, "172.18.") {
		m.t.Fatalf("%+v %v", s, err)
	}
	m.sh("root", "ip route add 10.77.0.0/16 via 10.99.1.2")
	for sub, why := range map[string]string{"172.18.5.0/24": "libvirt", "10.0.2.0/25": "belongs to", "10.77.3.0/24": "a route", "10.99.1.0/24": "link v1", "172.20.0.1/24": "did you mean", "8.8.8.0/24": "private"} {
		m.refused(docker.NetworkID, create("lab", sub), why)
	}
	m.want(docker.NetworkID, create("lab", s.Subnet), operation.Done)
	if !strings.Contains(m.sh("root", "ip route"), s.Subnet) {
		m.t.Error("the kernel has no route to the new network")
	}
	m.refused(docker.NetworkID, create("lab2", s.Subnet), "Docker network lab")
	in := create("closed", "10.88.0.0/24")
	in.Internal = true
	m.want(docker.NetworkID, in, operation.Done)
	id := func(name string) string {
		return strings.TrimSpace(m.sh("root", "docker network inspect "+name+" -f '{{.Id}}'"))
	}
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "one", Start: true, Network: "lab"}, operation.Done)
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "two", Start: true, Network: "closed"}, operation.Done)
	c := docker.ConnectParams{Container: m.ctr("one").ID, Network: id("closed")}
	m.want(docker.ConnectID, c, operation.Done)
	m.gives("docker exec two wget -qO- http://one:8080/", "one")
	if out, err := m.try("root", "docker exec two wget -T 3 -qO- http://10.99.1.1:22/"); err == nil {
		m.t.Errorf("the closed network has a way out: %s", out)
	}
	m.refused(docker.NetworkID, docker.NetworkParams{Action: docker.Remove, ID: id("closed")}, "one")
	c.Disconnect = true
	m.want(docker.ConnectID, c, operation.Done)
	if _, err := m.try("root", "docker exec two wget -T 3 -qO- http://one:8080/"); err == nil {
		m.t.Error("still connected")
	}
	m.sh("root", "docker stop -t 1 two >/dev/null")
	m.refused(docker.NetworkID, docker.NetworkParams{Action: docker.Remove, ID: id("closed")}, "even if they do not run")
	m.sh("root", "docker rm -fv one two >/dev/null")
	for _, n := range []string{"closed", "lab"} {
		m.want(docker.NetworkID, docker.NetworkParams{Action: docker.Remove, ID: id(n)}, operation.Done)
	}
	m.refused(docker.NetworkID, docker.NetworkParams{Action: docker.Remove, ID: id("bridge")}, "belongs to Docker")
	m.sh("root", "ip route del 10.77.0.0/16; ! ip route | grep -q '"+s.Subnet+"'")
}

func dockerDaemon(m *machine) {
	m.sh("root", `docker run -d --name plain `+web+` >/dev/null; docker run -d --name stays --restart always `+web+` >/dev/null; docker run -d --name asleep `+web+` >/dev/null; docker pause asleep >/dev/null`)
	text, _ := m.planText(docker.ServiceID, docker.ServiceParams{Action: services.Restart})
	m.contains(text, "plain", "DAST starts it again", "by itself")
	running := func(want string) {
		m.t.Helper()
		m.gives("docker ps -a --format '{{.Names}} {{.State}}' | sort", want)
	}
	all := "asleep paused\nplain running\nstays running"
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Restart}, operation.Done)
	running(all)
	// Often, because systemd limits it.
	for range 4 {
		m.want(docker.ServiceID, docker.ServiceParams{Action: services.Restart}, operation.Done)
	}
	running(all)

	// With live-restore the same processes go on.
	v := m.docker()
	s := docker.Settings{LogSize: 5, LogFiles: 2, Pools: v.Settings.Pools, LiveRestore: true}
	pids := "docker inspect plain stays asleep -f '{{.State.Pid}}'"
	old := strings.TrimSpace(m.sh("root", pids))
	m.want(docker.SettingsID, s, operation.Done)
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Restart}, operation.Done)
	s.DNS = []string{"9.9.9.9"}
	m.want(docker.SettingsID, s, operation.Done)
	m.gives(pids, old)
	m.refused(docker.RemoveID, struct{}{}, "Stop them first")
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Stop}, operation.Done)
	m.sh("root", "test -e /proc/"+strings.Fields(old)[0])
	m.refused(docker.RemoveID, struct{}{}, "still running without Docker")
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Start}, operation.Done)
	m.gives(pids, old)
	s.LiveRestore, s.DNS = false, nil
	m.want(docker.SettingsID, s, operation.Done)
	running(all)

	// Without it they end. A program that asks does not start Docker again.
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Stop}, operation.Done)
	if out, err := m.try("root", "docker ps"); err == nil {
		m.t.Errorf("Docker came back: %s", out)
	}
	if v := m.docker(); v.Engine != nil || v.Service.Active != "inactive" {
		m.t.Errorf("%+v", v.Service)
	}
	m.gives("pgrep -c containerd-shim || true", "0")
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Start}, operation.Done)
	m.gives("docker inspect plain stays -f '{{.State.Status}}'", "exited\nrunning")
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Disable}, operation.Done)
	m.gives("systemctl is-enabled docker.service docker.socket || true", "disabled\ndisabled")
	m.want(docker.ServiceID, docker.ServiceParams{Action: services.Enable}, operation.Done)
	m.gives("systemctl is-enabled docker.service docker.socket", "enabled\nenabled")

	// A container that deletes itself makes the restart destructive.
	m.sh("root", "docker run -d --rm --name gone "+web+" >/dev/null")
	if text, p := m.planText(docker.ServiceID, docker.ServiceParams{Action: services.Restart}); p.Phrase == "" || !strings.Contains(text, "stops and is deleted") {
		m.t.Errorf("%s", text)
	}
	m.sh("root", "docker rm -fv gone plain stays asleep >/dev/null")
}

const composeFile = `mkdir -p /srv/site; chmod 755 /srv/site
cat > /srv/site/compose.yaml <<'X'
services:
  front:
    image: 127.0.0.1:5000/web:1
    ports: ["127.0.0.1:8090:8080"]
    volumes: ["keep:/keep"]
    environment: {SITE_TOKEN: "${TOKEN}", MODE: plain}
    depends_on: [back]
  back:
    image: 127.0.0.1:5000/app:latest
    restart: unless-stopped
volumes: {keep: {}}
X
echo 'TOKEN=` + secret + `' > /srv/site/.env`

func dockerCompose(m *machine) {
	m.sh("root", composeFile)
	files := []string{"/srv/site/compose.yaml"}
	check := func() (s docker.Stack) {
		m.t.Helper()
		if err := json.Unmarshal(m.want(docker.CheckFileID, docker.FileParams{Files: files}, operation.Done).Data, &s); err != nil {
			m.t.Fatal(err)
		}
		if b, _ := json.Marshal(s); strings.Contains(string(b), secret) {
			m.t.Error("the check shows the value of a variable")
		}
		return
	}
	s := check()
	if s.Project != "site" || len(s.Services) != 2 || len(s.Missing()) != 0 || s.Services[1].Name != "front" || len(s.Services[1].Env) != 2 || len(s.Services[1].Points) != 0 {
		m.t.Fatalf("%+v", s)
	}
	up := docker.ComposeParams{Action: docker.Up, Project: "site", Files: files}
	text, p := m.planText(docker.ComposeID, up)
	m.contains(text, "site-front-1", "site-back-1", "site_keep", "site_default", "this computer")
	if p.Phrase != "" || strings.Contains(text, secret) {
		m.t.Errorf("%s", text)
	}
	m.want(docker.ComposeID, up, operation.Done)
	m.gives("curl -s http://127.0.0.1:8090/", "one")
	if text, p := m.planText(docker.ComposeID, up); !p.Nothing {
		m.t.Errorf("a second start is not recognised: %s", text)
	}
	m.sh("root", "docker exec site-front-1 sh -c 'echo precious > /keep/p; echo loose > /inside'")
	v := m.docker()
	if len(v.Projects) != 1 || v.Projects[0].Running != 2 || !slices.Equal(v.Projects[0].Files, files) {
		m.t.Errorf("%+v", v.Projects)
	}
	do := func(a string) {
		m.want(docker.ComposeID, docker.ComposeParams{Action: a, Project: "site"}, operation.Done)
	}
	do(docker.Stop)
	m.gives("docker ps -q | wc -l", "0")
	do(docker.Start)
	do(docker.Restart)
	m.gives("curl -s http://127.0.0.1:8090/; docker exec site-front-1 cat /keep/p", "one\nprecious")

	// A change replaces one container, and the plan says what that costs.
	m.sh("root", "sed -i 's/MODE: plain/MODE: fancy/' /srv/site/compose.yaml")
	text, p = m.planText(docker.ComposeID, up)
	m.contains(text, "what was changed inside it are deleted")
	if p.Phrase != "site" {
		m.t.Errorf("%q", p.Phrase)
	}
	// The file changes once more after the plan.
	r, resp := m.plan(docker.ComposeID, up)
	m.sh("root", "sed -i 's/MODE: fancy/MODE: other/' /srv/site/compose.yaml")
	r.Action, r.Confirm = "execute", operation.Confirmation{Digest: resp.Plan.Digest(), Typed: "site"}
	if o := m.call(r).Outcome; o == nil || o.Status != operation.Refused {
		m.t.Errorf("%+v", o)
	}
	m.want(docker.ComposeID, up, operation.Done)
	m.gives("docker exec site-front-1 sh -c 'cat /keep/p; ls /inside 2>/dev/null; echo $MODE'", "precious\nother")

	// The whole project goes, its data stays.
	text, _ = m.planText(docker.ComposeID, docker.ComposeParams{Action: docker.Down, Project: "site"})
	m.contains(text, "site_keep", "with all data", "unnamed volume")
	do(docker.Down)
	m.gives("docker ps -aq | wc -l; cat /var/lib/docker/volumes/site_keep/_data/p; docker network ls --format '{{.Name}}' | grep -c site || true", "0\nprecious\n0")
	m.want(docker.ComposeID, up, operation.Done)
	m.gives("docker exec site-front-1 cat /keep/p", "precious")
	do(docker.Down)

	// Failures leave nothing.
	left := func() string {
		return m.sh("root", "docker ps -aq --no-trunc | sort; docker volume ls -q | sort; docker network ls -q | sort")
	}
	before := left()
	m.sh("root", "(timeout 300 nc -lk -s 127.0.0.1 -p 8090 || timeout 300 busybox nc -lk -s 127.0.0.1 -p 8090) </dev/null >/dev/null 2>&1 & sleep 1")
	o := m.want(docker.ComposeID, up, operation.RolledBack)
	m.t.Logf("taken port: %s", o.Error)
	if strings.Contains(fmt.Sprint(o), secret) {
		m.t.Error("the error shows the value")
	}
	if now := left(); now != before {
		m.t.Errorf("left behind:\n%s\nbefore\n%s", now, before)
	}
	m.sh("root", "pkill -f '[n]c -lk' || true")

	// What opens the computer has to be typed, and is found again.
	m.sh("root", `cat > /srv/site/risky.yaml <<'X'
name: risky
services:
  all:
    image: 127.0.0.1:5000/web:1
    privileged: true
    pid: host
    cap_add: [SYS_ADMIN]
    security_opt: ["seccomp:unconfined"]
    volumes: ["/etc:/host:ro", "/var/run/docker.sock:/s", "sneaky:/y"]
  open:
    image: 127.0.0.1:5000/web:1
    security_opt: ["systempaths=unconfined", "label:disable"]
    device_cgroup_rules: ["c 1:3 r"]
    devices: ["/dev/null:/dev/x"]
volumes: {sneaky: {driver_opts: {type: none, o: bind, device: /boot}}}
X`)
	files = []string{"/srv/site/risky.yaml"}
	s = check()
	kinds := ""
	for _, p := range s.Services[0].Points {
		kinds += p.Kind + " "
	}
	m.contains(kinds, docker.PointPrivileged, docker.PointHost, docker.PointRights, docker.PointShield, docker.PointSocket, docker.PointDirectory)
	m.contains(fmt.Sprint(s.Services[0].Points), "/boot", "/etc")
	risky := docker.ComposeParams{Action: docker.Up, Project: "risky", Files: files}
	if _, p := m.planText(docker.ComposeID, risky); p.Phrase != "risky" {
		m.t.Errorf("%q", p.Phrase)
	}
	m.want(docker.ComposeID, risky, operation.Done)
	if c := m.ctr("risky-all-1"); len(c.Points) < 7 {
		m.t.Errorf("%+v", c.Points)
	}
	if c := m.ctr("risky-open-1"); len(c.Points) != 4 {
		m.t.Errorf("%+v", c.Points)
	}
	m.want(docker.ComposeID, docker.ComposeParams{Action: docker.Down, Project: "risky"}, operation.Done)
	m.sh("root", "docker volume rm risky_sneaky >/dev/null; chmod 666 /srv/site/risky.yaml")
	m.refused(docker.ComposeID, risky, "every user can change")

	// Files that Compose does not accept, quoting them only on the screen.
	m.sh("root", `printf 'services: {a: {image: x, environment: {P: "`+secret+`"}, ports: ["x:y:z:`+secret+`"]}}' > /srv/site/broken.yaml`)
	var b docker.Stack
	if err := json.Unmarshal(m.want(docker.CheckFileID, docker.FileParams{Files: []string{"/srv/site/broken.yaml"}}, operation.Done).Data, &b); err != nil || b.Trouble == "" {
		m.t.Errorf("%+v %v", b, err)
	}
	m.refused(docker.ComposeID, docker.ComposeParams{Action: docker.Up, Project: "site", Files: []string{"/srv/site/broken.yaml"}}, "Let DAST check them")
	m.gives(`grep -rl '`+pattern+`' /var/log /var/lib/dast /run /etc /home /tmp 2>/dev/null || true; journalctl --no-pager -q -o export | grep -a '`+pattern+`' || true`, "")
	m.sh("root", "rm -r /srv/site")
}

func dockerFirewall(m *machine) {
	if o := m.do(packages.ChangeID, packages.ChangeParams{Action: packages.Install, Names: []string{"ufw"}, Missing: true}); o.Status != operation.Done && o.Status != operation.Nothing {
		m.t.Fatalf("%+v", o)
	}
	m.sh("root", "ufw allow 22/tcp >/dev/null; ufw allow 2222/tcp >/dev/null; ufw default deny incoming >/dev/null")
	m.sh("root", "ufw --force enable >/dev/null")
	m.sh("root", "docker run -d --name open -p 8082:8080 "+web+" >/dev/null; docker run -d --name local -p 127.0.0.1:8081:8080 "+web+" >/dev/null; sleep 1; (cd /srv; timeout 60 python3 -m http.server 8083 >/dev/null 2>&1 &); sleep 1")
	if m.outside("10.99.1.1", 8083) {
		m.t.Error("UFW does not work")
	}
	if !m.outside("10.99.1.1", 8082) {
		m.t.Error("DAST says that published ports pass UFW, and this one does not")
	}
	if m.outside("10.99.1.1", 8081) {
		m.t.Error("port 8081 can be reached from outside")
	}
	for _, p := range m.ctr("open").Ports {
		if who, all := p.Reach(0); !all || !strings.Contains(who, "past UFW") {
			m.t.Errorf("%s", who)
		}
	}
	var w firewall.View
	if err := json.Unmarshal(m.want(firewall.ViewID, struct{}{}, operation.Done).Data, &w); err != nil || !w.Docker {
		m.t.Errorf("the firewall screen does not know about Docker: %v", err)
	}
	// The way past 127.0.0.1 that Docker before 28 leaves to neighbours.
	addr := strings.TrimSpace(m.sh("root", "docker inspect local -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'"))
	m.sh("root", "ufw --force disable >/dev/null; ip -n n1 route add "+addr+" via 10.99.1.1")
	old, direct := m.docker().Engine.Major() < 28, m.outside(addr, 8080)
	if old != direct {
		m.t.Errorf("Docker before 28: %v, a neighbour gets in: %v", old, direct)
	}
	if who, _ := (docker.Port{Address: "127.0.0.1"}).Reach(m.docker().Engine.Major()); strings.Contains(who, "same local network") != direct {
		m.t.Errorf("DAST says %q", who)
	}
	m.sh("root", "docker rm -fv open local >/dev/null")
}

func dockerAudit(m *machine) {
	find := func() (l []docker.Finding, text string) {
		l = docker.Audit(m.docker(), time.Now())
		for _, f := range l {
			text += fmt.Sprintf("%s: %s: %s\n", f.Severity, f.Object, f.What)
		}
		return
	}
	m.sh("root", "docker rm -fv $(docker ps -aq) >/dev/null 2>&1 || true")
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "clean", Start: true, User: "1000", ReadOnly: true, Memory: 64 << 20, CPUs: 5e8,
		Ports: []docker.Port{{Proto: "tcp", Container: 8080, Address: "127.0.0.1", Host: 8081}}}, operation.Done)
	if _, s := find(); s != "" {
		m.t.Errorf("a clean container has findings:\n%s", s)
	}
	// A container from a time without a limit for logs.
	m.sh("root", `docker rm -fv clean >/dev/null; cp -p /etc/docker/daemon.json /root/dj
jq 'del(."log-opts")' /root/dj > /etc/docker/daemon.json; systemctl reset-failed docker; systemctl restart docker.socket docker.service
tar -C /root/img -c . | docker import - homemade:1 >/dev/null
docker run -d --name f9 homemade:1 /bin/busybox sleep 1000 >/dev/null
cat /root/dj > /etc/docker/daemon.json; systemctl reset-failed docker; systemctl restart docker.socket docker.service
W=127.0.0.1:5000/web:1
docker run -d --name f1 --privileged $W >/dev/null
docker run -d --name f2 --cap-add SYS_ADMIN --cap-add NET_ADMIN $W >/dev/null
docker run -d --name f3 --network host --pid host --ipc host $W httpd -f -p 8099 >/dev/null
docker run -d --name f4 -v /var/run/docker.sock:/s -v /etc:/e:ro -v /:/r $W >/dev/null
docker run -d --name f5 --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined $W >/dev/null
docker run -d --name f6 -p 8082:8080 -e DB_PASSWORD=x -e KEY_FILE=/y $W >/dev/null
docker run -d --name f7 --restart always $W sh -c 'exit 4' >/dev/null
docker run -d --name f8 --health-cmd 'exit 1' --health-interval 1s --health-retries 1 $W >/dev/null
usermod -aG docker bob; chmod 666 /run/docker.sock; sleep 12`)
	_, s := find()
	m.t.Log(s)
	for _, w := range []string{"container f1: it is privileged", "container f2: it has the extra right SYS_ADMIN", "extra right NET_ADMIN", "container f3: it uses the network of this computer", "f3: it sees and can stop", "f3: it shares memory",
		"container f4: it gets the socket", "f4: it can read /etc", "f4: it can change /", "f5: the protection seccomp", "f5: the protection apparmor", "f5: protected parts of the kernel", "f6: port 8082/tcp is open", "seem to hold secrets: DB_PASSWORD\n",
		"container f7: it ends again and again", "container f8: its health check fails", "f6: its programs run as root", "f6: its programs can change their own files", "f6: it may use all memory", "container f9: its log grows without limit",
		"members of the group docker: bob", "every user of this computer may use its socket"} {
		m.contains(s, w)
	}
	if strings.Contains(s, "SELinux") {
		m.t.Error("the audit reports what Docker does by itself")
	}
	// The interface over the network, without and with TLS.
	m.sh("root", `gpasswd -d bob docker >/dev/null; docker rm -fv $(docker ps -aq) >/dev/null; docker rmi homemade:1 >/dev/null
mkdir -p /etc/systemd/system/docker.service.d; . /etc/default/docker 2>/dev/null || true
printf '[Service]\nExecStart=\nExecStart=%s -H fd:// -H tcp://127.0.0.1:2375 --containerd=/run/containerd/containerd.sock\n' "$(command -v dockerd)" > /etc/systemd/system/docker.service.d/t.conf
systemctl daemon-reload; systemctl restart docker.socket docker.service`)
	_, s = find()
	m.contains(s, "takes orders over the network at 127.0.0.1:2375")
	m.sh("root", "rm -r /etc/systemd/system/docker.service.d; systemctl daemon-reload; systemctl reset-failed docker; systemctl restart docker.socket docker.service")
	if _, s = find(); s != "" {
		m.t.Errorf("findings remain:\n%s", s)
	}
}

func dockerReboot(m *machine) {
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "back", Start: true, Restart: "unless-stopped", Ports: []docker.Port{{Proto: "tcp", Container: 8080, Address: "127.0.0.1", Host: 8081}},
		Places: []docker.Place{{Volume: "shopdata", Target: "/store"}}}, operation.Done)
	m.want(docker.CreateID, docker.CreateParams{Image: web, Name: "once", Start: true}, operation.Done)
	m.reboot()
	for range 30 {
		if _, err := m.try("root", "curl -sf http://127.0.0.1:8081/"); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	m.gives("curl -s http://127.0.0.1:8081/; docker exec back cat /store/p; docker inspect once -f '{{.State.Status}}'", "one\nprecious\nexited")
}

func dockerRemoval(m *machine) {
	m.refused(docker.RemoveID, struct{}{}, "back")
	m.act("back", docker.Stop, operation.Done)
	text, _ := m.planText(docker.RemoveID, struct{}{})
	m.contains(text, "docker.io", "stay in /var/lib/docker")
	m.want(docker.RemoveID, struct{}{}, operation.Done)
	if s := m.state("docker.io"); strings.HasPrefix(s, "ii") {
		m.t.Error(s)
	}
	m.gives("cat /var/lib/docker/volumes/shopdata/_data/p; pgrep -c dockerd || true", "precious\n0")
	if v := m.docker(); v.Engine != nil || v.Has("engine") {
		m.t.Errorf("%+v", v)
	}
	// Everything is there again after a new installation.
	m.want(docker.InstallID, docker.InstallParams{}, operation.Done)
	m.act("back", docker.Start, operation.Done)
	m.gives("docker exec back cat /store/p", "precious")
	log := m.sh("root", "cat /var/log/dast/dast.log")
	if regexp.MustCompile(secret).MatchString(log) || !strings.Contains(log, docker.CreateID) {
		m.t.Error("the log is not as it should be")
	}
}
