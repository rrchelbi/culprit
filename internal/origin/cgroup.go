package origin

import (
	"strings"
)

type cgroup struct {
	unit             string
	underUserManager bool
	containerID      string
	runtime          string
}

// parseCgroup reads the unified (v2) hierarchy line. On a pure cgroup v1
// system there is none, and the result is empty.
func parseCgroup(content string) cgroup {
	for line := range strings.Lines(content) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			return parseCgroupPath(path)
		}
	}
	return cgroup{}
}

func parseCgroupPath(path string) cgroup {
	var cg cgroup
	parts := strings.Split(strings.Trim(path, "/"), "/")
	userManagerDepth := -1
	for i, part := range parts {
		if strings.HasPrefix(part, "user@") && strings.HasSuffix(part, ".service") {
			userManagerDepth = i
			continue
		}
		if id, runtime, ok := containerIn(parts, i); ok {
			cg.containerID, cg.runtime = id, runtime
		}
		if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") {
			cg.unit = part
			cg.underUserManager = userManagerDepth >= 0
		}
	}
	return cg
}

var containerScopePrefixes = []struct{ prefix, runtime string }{
	{"docker-", "docker"},
	{"libpod-", "podman"},
	{"cri-containerd-", "kubernetes"},
	{"crio-", "kubernetes"},
}

// containerIn recognises both cgroup drivers: systemd names a container's
// cgroup docker-<id>.scope, cgroupfs puts it at /docker/<id>.
func containerIn(parts []string, i int) (id, runtime string, ok bool) {
	part := parts[i]
	if name, isScope := strings.CutSuffix(part, ".scope"); isScope {
		for _, p := range containerScopePrefixes {
			if id, ok := strings.CutPrefix(name, p.prefix); ok && isContainerID(id) {
				return id, p.runtime, true
			}
		}
	}
	if i > 0 && isContainerID(part) {
		switch parent := parts[i-1]; {
		case parent == "docker":
			return part, "docker", true
		case strings.HasPrefix(parts[0], "kubepods"):
			return part, "kubernetes", true
		}
	}
	return "", "", false
}

func isContainerID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		isHex := '0' <= c && c <= '9' || 'a' <= c && c <= 'f'
		if !isHex {
			return false
		}
	}
	return true
}
