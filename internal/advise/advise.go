// Package advise suggests how to stop the processes writing to a file. It only
// builds commands for the user to run; it never runs them.
package advise

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rrchelbi/culprit/internal/origin"
	"github.com/rrchelbi/culprit/internal/proc"
	"github.com/rrchelbi/culprit/internal/scan"
)

type Writer struct {
	Process scan.Process
	Origin  origin.Origin
	// Exited writers were caught by a watch but are gone now: there is
	// nothing left to kill, but what started them may run them again.
	Exited bool
}

type Advice struct {
	Origin   string   `json:"origin"`
	PIDs     []int    `json:"pids"`
	Commands []string `json:"commands"`
	Notes    []string `json:"notes,omitempty"`
}

// env is everything advise reads from the system, so tests can replace it.
// The commands it runs only read state: systemctl show, docker inspect and
// crontab -l.
type env struct {
	euid     int
	run      func(name string, args ...string) (string, error)
	readFile func(path string) ([]byte, error)
	glob     func(pattern string) ([]string, error)
	cmdline  func(pid int) ([]string, error)
	status   func(pid int) (proc.Status, error)
}

const lookupTimeout = 2 * time.Second

func systemEnv() env {
	return env{
		euid:     os.Geteuid(),
		run:      runWithTimeout,
		readFile: os.ReadFile,
		glob:     filepath.Glob,
		cmdline:  proc.ReadCmdline,
		status:   proc.ReadStatus,
	}
}

func runWithTimeout(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// For groups writers by what has to be stopped, so a service with ten
// processes gets one systemctl command rather than ten kills.
func For(writers []Writer) []Advice {
	return systemEnv().adviseAll(writers)
}

func (e env) adviseAll(writers []Writer) []Advice {
	advice := []Advice{}
	for _, ws := range grouped(writers) {
		o := ws[0].Origin
		a := Advice{Origin: o.String(), PIDs: pidsOf(ws)}
		switch o.Kind {
		case origin.KindService, origin.KindUserService:
			e.adviseService(&a, o, ws[0].Process)
		case origin.KindContainer:
			e.adviseContainer(&a, o, ws)
		case origin.KindCron:
			e.adviseCron(&a, o, ws)
		default:
			a.Commands = []string{e.kill(ws)}
		}
		a.Commands = slices.DeleteFunc(a.Commands, func(c string) bool { return c == "" })
		if !slices.ContainsFunc(ws, func(w Writer) bool { return !w.Exited }) {
			a.Notes = append([]string{exitedNote(o)}, a.Notes...)
		}
		advice = append(advice, a)
	}
	return advice
}

func grouped(writers []Writer) [][]Writer {
	var order []string
	groups := map[string][]Writer{}
	for _, w := range writers {
		k := groupKey(w)
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], w)
	}
	all := make([][]Writer, len(order))
	for i, k := range order {
		all[i] = groups[k]
	}
	return all
}

func groupKey(w Writer) string {
	o := w.Origin
	switch {
	case o.Kind == origin.KindService || o.Kind == origin.KindUserService:
		return fmt.Sprintf("%s:%d:%s", o.Kind, w.Process.UID, o.Unit)
	case o.Kind == origin.KindContainer && o.ContainerID != "":
		return "container:" + o.ContainerID
	case o.Kind == origin.KindCron && o.JobPID != 0:
		return "cron:" + strconv.Itoa(o.JobPID)
	}
	return string(o.Kind)
}

func pidsOf(writers []Writer) []int {
	pids := make([]int, len(writers))
	for i, w := range writers {
		pids[i] = w.Process.PID
	}
	return pids
}

// kill leaves out the writers that exited, and is empty if all did.
func (e env) kill(writers []Writer) string {
	var running []Writer
	var pids []string
	for _, w := range writers {
		if !w.Exited {
			running = append(running, w)
			pids = append(pids, strconv.Itoa(w.Process.PID))
		}
	}
	if len(running) == 0 {
		return ""
	}
	return e.sudoUnlessOwner(running) + "kill " + strings.Join(pids, " ")
}

func exitedNote(o origin.Origin) string {
	killedDirectly := o.Kind == origin.KindManual || o.Kind == origin.KindSSH || o.Kind == origin.KindUnknown
	if !killedDirectly || len(o.Chain) == 0 {
		return "It has already exited."
	}
	return fmt.Sprintf("It has already exited. It was started by %s (PID %d), which may run it again.",
		o.Chain[0].Comm, o.Chain[0].PID)
}

func (e env) sudoUnlessOwner(writers []Writer) string {
	for _, w := range writers {
		if w.Process.UID != e.euid {
			return e.sudo()
		}
	}
	return ""
}

func (e env) sudo() string {
	if e.euid == 0 {
		return ""
	}
	return "sudo "
}

// systemctl gives the command to manage o's unit with, and the scope
// arguments it needs, as for a user service of another user.
func (e env) systemctl(o origin.Origin, p scan.Process) (command string, scope []string) {
	prefix := e.sudo()
	if o.Kind == origin.KindUserService {
		scope, prefix = []string{"--user"}, ""
		if p.UID != e.euid {
			scope, prefix = []string{"--user", "-M", p.User + "@"}, e.sudo()
		}
	}
	return prefix + strings.Join(slices.Concat([]string{"systemctl"}, scope), " "), scope
}

func (e env) adviseService(a *Advice, o origin.Origin, p scan.Process) {
	systemctl, scope := e.systemctl(o, p)
	props := e.unitProperties(scope, o.Unit, "Restart", "TriggeredBy")
	units := []string{o.Unit}
	if timers := strings.Fields(props["TriggeredBy"]); len(timers) > 0 {
		units = append(timers, o.Unit)
		a.Notes = append(a.Notes, fmt.Sprintf("Started by %s: stop the timer too, or it will run again.", strings.Join(timers, ", ")))
	}
	a.Commands = []string{systemctl + " stop " + strings.Join(units, " ")}
	if r := props["Restart"]; r != "" && r != "no" {
		a.Notes = append(a.Notes, fmt.Sprintf("Restart=%s: killing its processes would only restart them.", r))
	}
}

func (e env) unitProperties(scope []string, unit string, names ...string) map[string]string {
	args := slices.Concat(scope, []string{"show", "--property=" + strings.Join(names, ","), "--", unit})
	out, err := e.run("systemctl", args...)
	props := map[string]string{}
	if err != nil {
		return props
	}
	for line := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	return props
}

func (e env) adviseContainer(a *Advice, o origin.Origin, writers []Writer) {
	if o.ContainerID == "" {
		a.Commands = []string{e.kill(writers)}
		a.Notes = []string{"It runs in a container whose ID could not be found; docker ps or podman ps lists them."}
		return
	}
	short := o.ContainerID[:12]
	switch o.Runtime {
	case "docker":
		e.adviseDocker(a, o.ContainerID)
	case "podman":
		a.Commands = []string{e.sudoUnlessOwner(writers) + "podman stop " + short}
	case "kubernetes":
		a.Commands = []string{e.sudo() + "crictl stop " + short}
		a.Notes = []string{"Kubernetes recreates stopped containers: scale down or fix the workload that owns its pod (crictl inspect " + short + ")."}
	default:
		a.Commands = []string{e.kill(writers)}
	}
}

const dockerInspectFormat = `{{.Name}}	{{.HostConfig.RestartPolicy.Name}}	` +
	`{{index .Config.Labels "com.docker.compose.project"}}	{{index .Config.Labels "com.docker.compose.service"}}`

func (e env) adviseDocker(a *Advice, id string) {
	name := id[:12]
	out, err := e.run("docker", "inspect", "--format", dockerInspectFormat, id)
	if err != nil {
		a.Commands = []string{"docker stop " + name}
		return
	}
	fields := strings.Split(strings.TrimRight(out, "\n"), "\t")
	for len(fields) < 4 {
		fields = append(fields, "")
	}
	if n := strings.TrimPrefix(fields[0], "/"); n != "" {
		name = n
	}
	restart, project, service := fields[1], fields[2], fields[3]

	if project != "" && service != "" {
		a.Commands = []string{fmt.Sprintf("docker compose -p %s stop %s", project, service)}
		a.Notes = append(a.Notes, fmt.Sprintf("Container %s belongs to Compose project %s: docker compose up would start it again.", name, project))
	} else {
		a.Commands = []string{"docker stop " + name}
	}
	if restart == "always" {
		a.Notes = append(a.Notes, "Restart policy always: it comes back when Docker restarts; docker update --restart=no "+name+" prevents that.")
	}
}

// Reclaim frees a deleted file's space without stopping anything: all
// descriptors share one inode, so truncating it through any of them empties
// it for every holder.
func Reclaim(holder scan.Process, fd int) Advice {
	return systemEnv().reclaim(holder, fd)
}

func (e env) reclaim(holder scan.Process, fd int) Advice {
	return Advice{
		Origin: "free its space now",
		PIDs:   []int{holder.PID},
		Commands: []string{fmt.Sprintf("%struncate -s 0 /proc/%d/fd/%d",
			e.sudoUnlessOwner([]Writer{{Process: holder}}), holder.PID, fd)},
		Notes: []string{"Its space would otherwise come back only once every process closes it. " +
			"What the file held is lost."},
	}
}

// NoReclaim stands in for Reclaim when processes map the deleted file:
// truncating it would pull pages out from under them, and their next access
// to those pages kills them with SIGBUS.
func NoReclaim(mappers []int) Advice {
	return Advice{
		Origin:   "free its space now",
		PIDs:     mappers,
		Commands: []string{},
		Notes: []string{"Truncating it would free its space but crash the processes that map it into memory. " +
			"The space comes back once every process above lets go of it."},
	}
}
