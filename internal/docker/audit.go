package docker

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Severity orders findings, the worst first.
type Severity int

// Severities of findings.
const (
	Grave Severity = iota
	Notable
	Minor
)

func (s Severity) String() string { return [...]string{"serious", "notable", "minor"}[s] }

// Finding is something that the audit would not leave as it is.
type Finding struct {
	Severity Severity
	// Object is what it is about, ID the container if it is one.
	Object, ID     string
	What, Why, How string
}

// tellTale finds names of variables that usually hold a secret. Names ending
// in _FILE only say where one is.
var tellTale = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|secret|token|credential|private_?key|api_?key|access_?key)`)

// oldImage is the age from which an image most likely lacks security updates.
const oldImage = 365 * 24 * time.Hour

const (
	howCreate = "Create the container again without it. DAST never creates one that has it"
	howAgain  = "Docker cannot change this for an existing container. Create it again"
)

var pointHelp = map[string][2]string{
	PointPrivileged: {"Whoever breaks into a program of this container has the whole computer", howCreate + ". Most programs need only one or two extra rights, or one device"},
	PointHost:       {"The separation between the container and this computer is partly gone", howCreate + ". Use published ports and networks of Docker instead"},
	PointRights:     {"This right is enough to leave the container or to watch the computer", howCreate + ", unless the program cannot work without it"},
	PointShield:     {"A fault in the container or in the kernel does more harm without this protection", howCreate},
	PointDevice:     {"The container can read or change what is behind the device, past all file rights", "Keep it only if the program needs this device"},
	PointSocket:     {"Over the socket a program can start a privileged container, and is root on this computer", howCreate + ". If a program has to see containers, put a filtering proxy in front of the socket"},
	PointDirectory:  {"The container can read secrets of this computer, or change files that root runs or believes", howCreate + ". Share only a directory made for it, below /srv for example"},
	PointUnknown:    {"What DAST cannot judge can be harmless or not", "Look at it yourself"},
}

// Audit judges everything in a view. It only reads.
func Audit(v View, now time.Time) (out []Finding) {
	add := func(s Severity, object, id, what, why, how string) {
		out = append(out, Finding{s, object, id, what, why, how})
	}
	const daemon = "Docker itself"
	for _, l := range v.TCP {
		if !l.TLS {
			add(Grave, daemon, "", "it takes orders over the network at "+l.Address+" without checking who sends them", "Whoever reaches this address is root on this computer", "Remove the address from \"hosts\" in "+configPath+" or from the options of the service, and use SSH (docker -H ssh://...) from other computers")
		}
	}
	var mode uint32
	var group string
	if n, _ := fmt.Sscanf(v.SocketMode, "%o %s", &mode, &group); n == 2 {
		if mode&0o006 != 0 {
			add(Grave, daemon, "", "every user of this computer may use its socket ("+v.SocketMode+")", "With that every user can become root", "The rights come from docker.socket (SocketMode). The usual value is 0660")
		}
		if group != "docker" && group != "root" && mode&0o060 != 0 {
			add(Notable, daemon, "", "the socket belongs to the group "+group, "Its members can become root", "Check SocketGroup in docker.socket")
		}
	}
	if len(v.Members) > 0 {
		add(Notable, daemon, "", "members of the group docker: "+strings.Join(v.Members, ", "), "They are root on this computer without a password and without a trace in the log of sudo", "Take out everybody who does not need it, under Users & Groups. sudo docker works as well")
	}
	if e := v.Engine; e != nil {
		if e.Debug {
			add(Notable, daemon, "", "it runs in debug mode", "It writes every request into the system log, including passwords in variables", "Remove \"debug\" from "+configPath+" and restart Docker")
		}
		if len(e.Insecure) > 0 {
			add(Notable, daemon, "", "it may use registries without encryption: "+strings.Join(e.Insecure, ", "), "Somebody on the way can exchange the images", "Give the registry a certificate and remove it from \"insecure-registries\" in "+configPath)
		}
	}
	for _, c := range v.Containers {
		who := "container " + c.Name
		for _, p := range c.Points {
			h := pointHelp[p.Kind]
			s := Grave
			if p.Kind == PointUnknown || p.Kind == PointDevice {
				s = Notable
			}
			add(s, who, c.ID, p.Text, h[0], h[1])
		}
		if c.Status == "restarting" || c.Restarts >= 5 && c.Running() {
			add(Grave, who, c.ID, fmt.Sprintf("it ends again and again (%d times, last with code %d)", c.Restarts, c.ExitCode), "It does not do its work and keeps the computer busy", "Its messages show the reason. Stop it until that is solved")
		}
		if c.OOM {
			add(Notable, who, c.ID, "it was ended for lack of memory", "It needs more than its limit or the computer allows", "Give it a higher limit, or find out why it needs so much")
		}
		if c.Health == "unhealthy" {
			add(Grave, who, c.ID, "its health check fails", "The program runs, but does not answer as it should", "See the last results of the check and the messages")
		}
		for _, p := range c.Ports {
			if to, all := p.Reach(v.Engine.Major()); all && c.Running() {
				add(Notable, who, c.ID, fmt.Sprintf("port %d/%s is open for %s", p.Host, p.Proto, to), "Docker forwards it before the rules of the firewall count", "If only this computer needs it, create the container again with the address 127.0.0.1")
			}
		}
		var secret []string
		for _, n := range c.Env {
			if tellTale.MatchString(n) && !strings.HasSuffix(strings.ToUpper(n), "_FILE") {
				secret = append(secret, n)
			}
		}
		if len(secret) > 0 {
			add(Notable, who, c.ID, "variables that seem to hold secrets: "+strings.Join(secret, ", "), "Docker stores them unencrypted, and every program in the container can read them", "Put the secret into a file that the container gets read-only. Many images accept a variable that ends in _FILE for it")
		}
		if c.LogDriver == "json-file" && c.LogOptions["max-size"] == "" {
			add(Notable, who, c.ID, "its log grows without limit", "It can fill the disk, and then nothing works any more", "Set a limit in the settings of Docker and create the container again")
		}
		if u, _, _ := strings.Cut(c.User, ":"); u == "" || u == "0" || u == "root" {
			add(Minor, who, c.ID, "its programs run as root inside the container", "A fault in the separation makes them root on this computer", howAgain+" with another user, if the image allows it")
		}
		if !c.ReadOnly {
			add(Minor, who, c.ID, "its programs can change their own files", "An intruder can store programs in it", howAgain+" with read-only files. Data belongs into volumes")
		}
		if c.Memory == 0 {
			add(Minor, who, c.ID, "it may use all memory", "A fault in it can stop everything else", "Set a limit on its screen")
		}
		if c.CPUs == 0 {
			add(Minor, who, c.ID, "it may use all processors", "A fault in it can slow down everything else", "Set a limit on its screen")
		}
	}
	for _, i := range v.Images {
		who := "image " + i.Title()
		if len(i.UsedBy) == 0 {
			continue // it does no harm as long as nothing runs from it
		}
		if len(i.Digests) == 0 {
			add(Minor, who, "", "it has no digest of a registry", "Nobody can tell where it comes from and whether it is still the published one", "If you did not make it yourself, download it from its registry")
		}
		if t := time.Unix(i.Created, 0); i.Created > 0 && now.Sub(t) > oldImage {
			add(Notable, who, "", "it was made on "+t.Format("2006-01-02"), "It most likely lacks security updates of more than a year", "Download a newer version and create the containers again: "+strings.Join(i.UsedBy, ", "))
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return int(a.Severity - b.Severity) })
	return
}
