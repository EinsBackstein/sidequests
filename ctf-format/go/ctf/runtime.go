package ctf

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The multi-container runtime contract (spec §7.6, ticket 99): the shape of
// `runtime`, its rules RT1–RT13, and the display rules OD1–OD3 of
// `generate.outputs`. The container reader only carries `runtime` (§7.6); these
// are the platform's checks, exposed so an importer can run them over a parsed
// manifest. Findings carry the spec's rule tag, because the tag is what two
// implementations are compared on.

// RuntimeVersionKey is the top-level manifest key that negotiates the
// container-list shape (RT1, M26, M27).
const RuntimeVersionKey = "runtime_version"

// RuntimeVersion is the one runtime_version this implementation understands.
const RuntimeVersion uint64 = 2

// ShorthandContainer and ShorthandRoute name what a single-image runtime
// projects to (§7.6).
const (
	ShorthandContainer = "challenge"
	ShorthandRoute     = "app"
)

// MaxInlineOutput is the most an `inline` generated output may carry (OD3).
const MaxInlineOutput = 4096

// PolicyIssue is one finding. Rule is the spec tag (RT3, P1, OD2, …); Key is the
// dotted manifest key it concerns. It is the platform's finding, not a container
// rejection: the file it was found in is still intact.
type PolicyIssue struct {
	Rule    string
	Key     string
	Message string
}

func (p PolicyIssue) Error() string { return "[" + p.Rule + "] " + p.Key + ": " + p.Message }

// ContainerPort is one exposed port.
type ContainerPort struct {
	Container uint16 `json:"container"`
	Protocol  string `json:"protocol"`
}

// HTTPProbe is an HTTP readiness probe.
type HTTPProbe struct {
	Path string `json:"path"`
	Port uint16 `json:"port"`
}

// ExecProbe is an exec readiness probe.
type ExecProbe struct {
	Command []string `json:"command"`
}

// ContainerReadiness is exactly one of HTTP, TCP or Exec (RT7).
type ContainerReadiness struct {
	HTTP    *HTTPProbe `json:"http,omitempty"`
	TCP     *uint16    `json:"tcp,omitempty"`
	Exec    *ExecProbe `json:"exec,omitempty"`
	Timeout string     `json:"timeout,omitempty"`
}

// ContainerResources are a container's requests and limits.
type ContainerResources struct {
	CPURequest    string  `json:"cpu_request,omitempty"`
	CPULimit      string  `json:"cpu_limit,omitempty"`
	MemoryRequest string  `json:"memory_request,omitempty"`
	MemoryLimit   string  `json:"memory_limit,omitempty"`
	Pids          *uint64 `json:"pids,omitempty"`
}

// Container is one container of the pod, in declaration order.
type Container struct {
	Name                   string              `json:"name"`
	Image                  string              `json:"image"`
	Args                   []string            `json:"args,omitempty"`
	Env                    map[string]string   `json:"env,omitempty"`
	Ports                  []ContainerPort     `json:"ports,omitempty"`
	Readiness              *ContainerReadiness `json:"readiness,omitempty"`
	Resources              *ContainerResources `json:"resources,omitempty"`
	ReadOnlyRootFilesystem bool                `json:"read_only_root_filesystem"`
	// InjectFlag and InjectSeed are the §26 opt-ins. CTF_SEED is flag-equivalent
	// (§22.3), so InjectSeed discloses the flag as surely as InjectFlag does.
	InjectFlag bool `json:"inject_flag"`
	InjectSeed bool `json:"inject_seed"`
}

// Route is one HTTP origin of an instance.
type Route struct {
	Name       string `json:"name"`
	TargetPort uint16 `json:"target_port"`
	Primary    bool   `json:"primary"`
}

// Mount is one container's mount of a volume.
type Mount struct {
	Container string `json:"container"`
	MountPath string `json:"mount_path"`
}

// EmptyDirMount is a scratch volume and the containers that mount it.
type EmptyDirMount struct {
	Name      string  `json:"name"`
	SizeLimit string  `json:"size_limit"`
	Mounts    []Mount `json:"mounts"`
}

// PVC is the instance's persistent volume.
type PVC struct {
	Size      string `json:"size,omitempty"`
	Container string `json:"container"`
	MountPath string `json:"mount_path"`
}

// Runtime is a manifest's runtime in the one shape a consumer reads.
type Runtime struct {
	Containers     []Container     `json:"containers"`
	Routes         []Route         `json:"routes"`
	EmptyDirMounts []EmptyDirMount `json:"empty_dir_mounts,omitempty"`
	PVC            *PVC            `json:"pvc,omitempty"`
}

// ---- Value readers ----

func (v Value) get(key string) (Value, bool) {
	if v.Kind != ValueMap {
		return Value{}, false
	}
	for _, p := range v.M {
		if p.Key.Kind == ValueText && p.Key.T == key {
			return p.Val, true
		}
	}
	return Value{}, false
}

func (v Value) textOf(key string) (string, bool) {
	x, ok := v.get(key)
	if !ok || x.Kind != ValueText {
		return "", false
	}
	return x.T, true
}

func (v Value) boolOf(key string) (val, present, valid bool) {
	x, ok := v.get(key)
	if !ok {
		return false, false, true
	}
	if x.Kind != ValueBool {
		return false, true, false
	}
	return x.U == 1, true, true
}

func portOf(v Value) (uint16, bool) {
	if v.Kind != ValueUint || v.U == 0 || v.U > 65535 {
		return 0, false
	}
	return uint16(v.U), true
}

func textsOf(v Value, ok bool) []string {
	if !ok || v.Kind != ValueArray {
		return nil
	}
	var out []string
	for _, e := range v.A {
		if e.Kind == ValueText {
			out = append(out, e.T)
		}
	}
	return out
}

func arrayOf(v Value, key string) []Value {
	x, ok := v.get(key)
	if !ok || x.Kind != ValueArray {
		return nil
	}
	return x.A
}

func (m *Manifest) runtimeValue() (Value, bool) {
	return m.index()["runtime"], m.index()["runtime"].Kind == ValueMap
}

// UsesContainerList reports whether the manifest's runtime uses a key that exists
// only in the container-list shape.
func (m *Manifest) UsesContainerList() bool {
	rt, ok := m.runtimeValue()
	if !ok {
		return false
	}
	for _, k := range []string{"containers", "routes", "empty_dir_mounts", "pvc"} {
		if _, present := rt.get(k); present {
			return true
		}
	}
	return false
}

// Runtime projects the manifest's runtime. A single-image runtime becomes one
// container named "challenge" with one primary route "app" on its first port; its
// container injects both the seed and the flag, because format 0.3's §26 injected
// both into the one container there was. The boolean is false when the manifest
// declares no runtime map.
func (m *Manifest) Runtime() (*Runtime, bool) {
	rt, ok := m.runtimeValue()
	if !ok {
		return nil, false
	}
	if _, list := rt.get("containers"); list {
		return projectList(rt), true
	}
	return projectShorthand(rt), true
}

func projectShorthand(rt Value) *Runtime {
	out := &Runtime{}
	image, ok := rt.textOf("image")
	if !ok {
		return out
	}
	c := Container{
		Name: ShorthandContainer, Image: image,
		ReadOnlyRootFilesystem: true, InjectFlag: true, InjectSeed: true,
	}
	c.Ports = portsOf(rt)
	if r, ok := rt.get("resources"); ok {
		res := &ContainerResources{}
		res.CPULimit, _ = r.textOf("cpu")
		res.MemoryLimit, _ = r.textOf("memory")
		if p, ok := r.get("pids"); ok && p.Kind == ValueUint {
			n := p.U
			res.Pids = &n
		}
		c.Resources = res
	}
	if r, ok := rt.get("readiness"); ok {
		ready := &ContainerReadiness{}
		if t, ok := r.get("tcp"); ok {
			if p, ok := portOf(t); ok {
				ready.TCP = &p
			}
		}
		ready.Timeout, _ = r.textOf("timeout")
		c.Readiness = ready
	}
	out.Containers = []Container{c}
	if len(c.Ports) > 0 {
		out.Routes = []Route{{Name: ShorthandRoute, TargetPort: c.Ports[0].Container, Primary: true}}
	}
	return out
}

func portsOf(v Value) []ContainerPort {
	var out []ContainerPort
	for _, p := range arrayOf(v, "ports") {
		port, pok := portOfKey(p, "container")
		proto, tok := p.textOf("protocol")
		if pok && tok {
			out = append(out, ContainerPort{Container: port, Protocol: proto})
		}
	}
	return out
}

func portOfKey(v Value, key string) (uint16, bool) {
	x, ok := v.get(key)
	if !ok {
		return 0, false
	}
	return portOf(x)
}

func projectList(rt Value) *Runtime {
	out := &Runtime{}
	for _, c := range arrayOf(rt, "containers") {
		name, nok := c.textOf("name")
		image, iok := c.textOf("image")
		if !nok || !iok {
			continue
		}
		ct := Container{Name: name, Image: image, ReadOnlyRootFilesystem: true}
		ct.Args = textsOf(c.get("args"))
		if env, ok := c.get("env"); ok && env.Kind == ValueMap {
			ct.Env = map[string]string{}
			for _, p := range env.M {
				if p.Key.Kind == ValueText && p.Val.Kind == ValueText {
					ct.Env[p.Key.T] = p.Val.T
				}
			}
		}
		ct.Ports = portsOf(c)
		if r, ok := c.get("readiness"); ok {
			ready := &ContainerReadiness{}
			if h, ok := r.get("http"); ok {
				path, pok := h.textOf("path")
				port, qok := portOfKey(h, "port")
				if pok && qok {
					ready.HTTP = &HTTPProbe{Path: path, Port: port}
				}
			}
			if t, ok := r.get("tcp"); ok {
				if p, ok := portOf(t); ok {
					ready.TCP = &p
				}
			}
			if e, ok := r.get("exec"); ok {
				ready.Exec = &ExecProbe{Command: textsOf(e.get("command"))}
			}
			ready.Timeout, _ = r.textOf("timeout")
			ct.Readiness = ready
		}
		if r, ok := c.get("resources"); ok {
			res := &ContainerResources{}
			res.CPURequest, _ = r.textOf("cpu_request")
			res.CPULimit, _ = r.textOf("cpu_limit")
			res.MemoryRequest, _ = r.textOf("memory_request")
			res.MemoryLimit, _ = r.textOf("memory_limit")
			if p, ok := r.get("pids"); ok && p.Kind == ValueUint {
				n := p.U
				res.Pids = &n
			}
			ct.Resources = res
		}
		if v, present, valid := c.boolOf("read_only_root_filesystem"); present && valid {
			ct.ReadOnlyRootFilesystem = v
		}
		if v, present, valid := c.boolOf("inject_flag"); present && valid {
			ct.InjectFlag = v
		}
		if v, present, valid := c.boolOf("inject_seed"); present && valid {
			ct.InjectSeed = v
		}
		out.Containers = append(out.Containers, ct)
	}
	for _, r := range arrayOf(rt, "routes") {
		name, nok := r.textOf("name")
		port, pok := portOfKey(r, "target_port")
		if !nok || !pok {
			continue
		}
		primary, _, _ := r.boolOf("primary")
		out.Routes = append(out.Routes, Route{Name: name, TargetPort: port, Primary: primary})
	}
	for _, d := range arrayOf(rt, "empty_dir_mounts") {
		name, nok := d.textOf("name")
		size, sok := d.textOf("size_limit")
		if !nok || !sok {
			continue
		}
		e := EmptyDirMount{Name: name, SizeLimit: size}
		for _, m := range arrayOf(d, "mounts") {
			c, cok := m.textOf("container")
			p, pok := m.textOf("mount_path")
			if cok && pok {
				e.Mounts = append(e.Mounts, Mount{Container: c, MountPath: p})
			}
		}
		out.EmptyDirMounts = append(out.EmptyDirMounts, e)
	}
	if p, ok := rt.get("pvc"); ok {
		c, cok := p.textOf("container")
		path, pok := p.textOf("mount_path")
		if cok && pok {
			pvc := &PVC{Container: c, MountPath: path}
			pvc.Size, _ = p.textOf("size")
			out.PVC = pvc
		}
	}
	return out
}

// ---- RT1–RT13 ----

func nameOK(s string, underscore bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case underscore && c == '_':
		case !underscore && c == '-':
		default:
			return false
		}
	}
	return true
}

func envNameOK(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		digit := c >= '0' && c <= '9'
		if i == 0 && !alpha {
			return false
		}
		if !alpha && !digit {
			return false
		}
	}
	return true
}

// CheckImageRef applies P1 and P2 to one image reference: it must end with
// "@sha256:" and 64 lowercase hex digits, and carry no tag. It returns the rule
// that is violated, or "" when the reference is acceptable.
func CheckImageRef(image string) string {
	at := strings.LastIndexByte(image, '@')
	if image == "" || at < 0 {
		return "P1"
	}
	name, digest := image[:at], image[at+1:]
	hex, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hex) != 64 {
		return "P1"
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return "P1"
		}
	}
	if name == "" {
		return "P1"
	}
	last := name[strings.LastIndexByte(name, '/')+1:]
	if strings.Contains(last, ":") {
		return "P2"
	}
	return ""
}

// MountPathProblem applies RT13 to one mount path, returning "" when it is
// acceptable.
func MountPathProblem(p string) string {
	switch {
	case p == "" || p[0] != '/':
		return "must be an absolute path"
	case len(p) > MaxPathLen:
		return "is longer than 4096 bytes"
	case p == "/":
		return "must not mount over the filesystem root"
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return "must not contain a control character"
		}
	}
	for _, c := range strings.Split(p[1:], "/") {
		if c == "" || c == "." || c == ".." {
			return "must be normalised: no empty, `.`, or `..` component"
		}
	}
	// `/ctf` itself shadows both injected paths; the two paths and everything
	// beneath them are where §26 injects the secret. Siblings such as /ctf/data
	// stay available.
	if p == "/ctf" || p == "/ctf/seed" || p == "/ctf/flag" ||
		strings.HasPrefix(p, "/ctf/seed/") || strings.HasPrefix(p, "/ctf/flag/") {
		return "must not be `/ctf`, `/ctf/seed` or `/ctf/flag`, nor lie beneath the injected paths (spec §26)"
	}
	return ""
}

// CheckRuntime applies RT1–RT13 to the manifest's runtime. A manifest with no
// runtime has no findings.
func (m *Manifest) CheckRuntime() []PolicyIssue {
	rt, ok := m.runtimeValue()
	if !ok {
		return nil
	}
	var issues []PolicyIssue
	if m.UsesContainerList() {
		issues = append(issues, m.checkNegotiation()...)
	}
	return append(issues, checkRuntimeValue(rt)...)
}

func (m *Manifest) checkNegotiation() []PolicyIssue {
	var issues []PolicyIssue
	idx := m.index()
	if v, ok := idx[RuntimeVersionKey]; !ok || v.Kind != ValueUint || v.U != RuntimeVersion {
		issues = append(issues, PolicyIssue{"RT1", RuntimeVersionKey,
			"a runtime that declares `containers`, `routes`, `empty_dir_mounts` or `pvc` needs `runtime_version: 2`"})
	}
	critical := false
	for _, e := range idx["crit"].A {
		if e.Kind == ValueText && e.T == RuntimeVersionKey {
			critical = true
		}
	}
	if !critical {
		issues = append(issues, PolicyIssue{"RT1", "crit",
			"a container-list runtime must name `runtime_version` in `crit`"})
	}
	return issues
}

func checkRuntimeValue(rt Value) []PolicyIssue {
	var issues []PolicyIssue
	add := func(rule, key, msg string) { issues = append(issues, PolicyIssue{rule, key, msg}) }

	containers, hasList := rt.get("containers")
	if !hasList {
		for _, k := range []string{"routes", "empty_dir_mounts", "pvc"} {
			if _, ok := rt.get(k); ok {
				add("RT2", "runtime."+k, "is only valid together with `runtime.containers`")
			}
		}
		return issues
	}
	for _, k := range []string{"image", "ports", "resources", "readiness"} {
		if _, ok := rt.get(k); ok {
			add("RT2", "runtime."+k, "belongs inside each container when `containers` is declared")
		}
	}
	if s, _ := rt.textOf("instancing"); s != "shared" && s != "per_team" {
		add("RT2", "runtime.instancing", "must be `shared` or `per_team`")
	}
	if s, _ := rt.textOf("ttl"); s == "" {
		add("RT2", "runtime.ttl", "must be a non-empty text value")
	}
	if containers.Kind != ValueArray || len(containers.A) == 0 {
		add("RT3", "runtime.containers", "must be a non-empty array")
	}

	var names []string
	var declared []uint16
	for i, c := range containers.A {
		issues = append(issues, checkContainer(c, i, &names, &declared)...)
	}
	issues = append(issues, checkRoutes(rt, declared)...)
	issues = append(issues, checkVolumes(rt, names)...)
	return issues
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func checkContainer(c Value, i int, names *[]string, declared *[]uint16) []PolicyIssue {
	var issues []PolicyIssue
	key := func(f string) string {
		if f == "" {
			return "runtime.containers[" + itoa(i) + "]"
		}
		return "runtime.containers[" + itoa(i) + "]." + f
	}
	add := func(rule, f, msg string) { issues = append(issues, PolicyIssue{rule, key(f), msg}) }
	if c.Kind != ValueMap {
		add("RT3", "", "must be a map")
		return issues
	}
	if n, ok := c.textOf("name"); ok && nameOK(n, false) {
		if contains(*names, n) {
			add("RT3", "name", "is not unique")
		}
		*names = append(*names, n)
	} else {
		add("RT3", "name", "must be text matching ^[a-z0-9-]+$")
	}
	if image, ok := c.textOf("image"); ok {
		if rule := CheckImageRef(image); rule != "" {
			add(rule, "image", "is not a digest-pinned image reference (spec §29.2)")
		}
	} else {
		add("P1", "image", "a container needs a digest-pinned `image`")
	}
	if a, ok := c.get("args"); ok {
		valid := a.Kind == ValueArray
		for _, e := range a.A {
			valid = valid && e.Kind == ValueText
		}
		if !valid {
			add("RT5", "args", "must be an array of text")
		}
	}
	if env, ok := c.get("env"); ok {
		if env.Kind != ValueMap {
			add("RT5", "env", "must be a map")
		} else {
			for _, p := range env.M {
				switch {
				case p.Key.Kind != ValueText || !envNameOK(p.Key.T) || p.Val.Kind != ValueText:
					add("RT5", "env", "entries must map a valid variable name to text")
				case strings.HasPrefix(p.Key.T, "CTF_"):
					add("RT5", "env", "must not set a `CTF_`-prefixed variable: the platform owns that namespace (spec §26)")
				}
			}
		}
	}
	if ports, ok := c.get("ports"); ok {
		if ports.Kind != ValueArray {
			add("RT6", "ports", "must be an array")
		} else {
			type pp struct {
				port  uint16
				proto string
			}
			seen := map[pp]bool{}
			for j, p := range ports.A {
				port, pok := portOfKey(p, "container")
				proto, tok := p.textOf("protocol")
				if !pok || !tok || (proto != "tcp" && proto != "udp") {
					add("RT6", "ports["+itoa(j)+"]", "needs a `container` port in 1..=65535 and a `protocol` of tcp or udp")
					continue
				}
				if seen[pp{port, proto}] {
					add("RT6", "ports["+itoa(j)+"]", "duplicates a port of this container")
				}
				seen[pp{port, proto}] = true
				*declared = append(*declared, port)
			}
		}
	}
	if r, ok := c.get("readiness"); ok {
		issues = append(issues, checkReadiness(r, key("readiness"))...)
	}
	if r, ok := c.get("resources"); ok {
		issues = append(issues, checkResources(r, key("resources"))...)
	}
	for _, f := range []string{"read_only_root_filesystem", "inject_flag", "inject_seed"} {
		if _, present, valid := c.boolOf(f); present && !valid {
			add("RT9", f, "must be a boolean")
		}
	}
	return issues
}

func checkReadiness(r Value, key string) []PolicyIssue {
	var issues []PolicyIssue
	add := func(f, msg string) { issues = append(issues, PolicyIssue{"RT7", key + f, msg}) }
	present := 0
	for _, k := range []string{"http", "tcp", "exec"} {
		if _, ok := r.get(k); ok {
			present++
		}
	}
	if present != 1 {
		add("", "must declare exactly one of `http`, `tcp` or `exec`")
	}
	if h, ok := r.get("http"); ok {
		path, _ := h.textOf("path")
		_, pok := portOfKey(h, "port")
		if !strings.HasPrefix(path, "/") || !pok {
			add(".http", "needs a `path` starting with `/` and a `port` in 1..=65535")
		}
	}
	if t, ok := r.get("tcp"); ok {
		if _, ok := portOf(t); !ok {
			add(".tcp", "must be a port in 1..=65535")
		}
	}
	if e, ok := r.get("exec"); ok {
		cmd, _ := e.get("command")
		valid := cmd.Kind == ValueArray && len(cmd.A) > 0
		for _, x := range cmd.A {
			valid = valid && x.Kind == ValueText && x.T != ""
		}
		if !valid {
			add(".exec", "needs a non-empty `command` array of non-empty text")
		}
	}
	if t, ok := r.get("timeout"); ok && (t.Kind != ValueText || t.T == "") {
		add(".timeout", "must be non-empty text")
	}
	return issues
}

func checkResources(r Value, key string) []PolicyIssue {
	var issues []PolicyIssue
	for _, f := range []string{"cpu_request", "cpu_limit", "memory_request", "memory_limit"} {
		if v, ok := r.get(f); ok && (v.Kind != ValueText || v.T == "") {
			issues = append(issues, PolicyIssue{"RT8", key + "." + f, "must be non-empty text"})
		}
	}
	if p, ok := r.get("pids"); ok && (p.Kind != ValueUint || p.U == 0) {
		issues = append(issues, PolicyIssue{"RT8", key + ".pids", "must be an integer of at least 1"})
	}
	return issues
}

func checkRoutes(rt Value, declared []uint16) []PolicyIssue {
	var issues []PolicyIssue
	routes := arrayOf(rt, "routes")
	if len(routes) == 0 {
		return []PolicyIssue{{"RT10", "runtime.routes", "a container-list runtime declares at least one route"}}
	}
	var seen []string
	primary := false
	for i, r := range routes {
		key := func(f string) string { return "runtime.routes[" + itoa(i) + "]." + f }
		if n, ok := r.textOf("name"); ok && nameOK(n, true) {
			if contains(seen, n) {
				issues = append(issues, PolicyIssue{"RT10", key("name"), "is not unique"})
			}
			seen = append(seen, n)
		} else {
			issues = append(issues, PolicyIssue{"RT10", key("name"), "must be text matching ^[a-z0-9_]+$"})
		}
		if p, ok := portOfKey(r, "target_port"); !ok {
			issues = append(issues, PolicyIssue{"RT10", key("target_port"), "must be a port in 1..=65535"})
		} else {
			found := false
			for _, d := range declared {
				found = found || d == p
			}
			if !found {
				issues = append(issues, PolicyIssue{"RT10", key("target_port"), "is not a port any container declares"})
			}
		}
		if v, present, valid := r.boolOf("primary"); present && !valid {
			issues = append(issues, PolicyIssue{"RT10", key("primary"), "must be a boolean"})
		} else if v {
			primary = true
		}
	}
	if !primary {
		issues = append(issues, PolicyIssue{"RT10", "runtime.routes", "at least one route must be `primary`"})
	}
	return issues
}

func checkVolumes(rt Value, containers []string) []PolicyIssue {
	var issues []PolicyIssue
	mounted := map[[2]string]bool{}
	mount := func(m Value, key, rule string) {
		name, _ := m.textOf("container")
		if !contains(containers, name) {
			issues = append(issues, PolicyIssue{rule, key + ".container", "must name a declared container"})
			return
		}
		path, ok := m.textOf("mount_path")
		if !ok {
			issues = append(issues, PolicyIssue{"RT13", key + ".mount_path", "is required and must be text"})
			return
		}
		if why := MountPathProblem(path); why != "" {
			issues = append(issues, PolicyIssue{"RT13", key + ".mount_path", why})
		} else if mounted[[2]string{name, path}] {
			issues = append(issues, PolicyIssue{"RT13", key + ".mount_path", "is already mounted in this container"})
		} else {
			mounted[[2]string{name, path}] = true
		}
	}
	if dirs, ok := rt.get("empty_dir_mounts"); ok {
		if dirs.Kind != ValueArray {
			issues = append(issues, PolicyIssue{"RT11", "runtime.empty_dir_mounts", "must be an array"})
		}
		var seen []string
		for i, d := range dirs.A {
			key := "runtime.empty_dir_mounts[" + itoa(i) + "]"
			if n, ok := d.textOf("name"); ok && nameOK(n, false) {
				if contains(seen, n) {
					issues = append(issues, PolicyIssue{"RT11", key + ".name", "is not unique"})
				}
				seen = append(seen, n)
			} else {
				issues = append(issues, PolicyIssue{"RT11", key + ".name", "must be text matching ^[a-z0-9-]+$"})
			}
			if s, _ := d.textOf("size_limit"); s == "" {
				issues = append(issues, PolicyIssue{"RT11", key + ".size_limit", "must be non-empty text"})
			}
			mounts := arrayOf(d, "mounts")
			if len(mounts) == 0 {
				issues = append(issues, PolicyIssue{"RT11", key + ".mounts", "must be a non-empty array"})
			}
			for j, m := range mounts {
				mount(m, key+".mounts["+itoa(j)+"]", "RT11")
			}
		}
	}
	if pvc, ok := rt.get("pvc"); ok {
		if pvc.Kind != ValueMap {
			issues = append(issues, PolicyIssue{"RT12", "runtime.pvc", "must be a map"})
		} else {
			if s, ok := pvc.get("size"); ok && (s.Kind != ValueText || s.T == "") {
				issues = append(issues, PolicyIssue{"RT12", "runtime.pvc.size", "must be non-empty text"})
			}
			mount(pvc, "runtime.pvc", "RT12")
		}
	}
	return issues
}

// ---- OD1–OD3 ----

// CheckOutputDisplay applies OD1 and OD2 to `generate.outputs[].display`.
func (m *Manifest) CheckOutputDisplay() []PolicyIssue {
	gen, ok := m.index()["generate"]
	if !ok {
		return nil
	}
	var issues []PolicyIssue
	for i, o := range arrayOf(gen, "outputs") {
		d, ok := o.get("display")
		if !ok {
			continue
		}
		key := "generate.outputs[" + itoa(i) + "].display"
		if d.Kind != ValueText || (d.T != "inline" && d.T != "download") {
			issues = append(issues, PolicyIssue{"OD1", key, "must be `inline` or `download`"})
		}
		if v, _, valid := o.boolOf("player_visible"); !valid || !v {
			issues = append(issues, PolicyIssue{"OD2", key, "requires a player-visible output"})
		}
	}
	return issues
}

// CheckInlineOutput applies OD3 to a produced output declared `inline`: at most
// 4096 bytes of UTF-8. The bytes only exist once a generator has run, so this is
// the check a platform applies to a produced output, not one a manifest reader
// can make.
func CheckInlineOutput(name string, b []byte) *PolicyIssue {
	key := "generate.outputs[" + name + "]"
	if len(b) > MaxInlineOutput {
		return &PolicyIssue{"OD3", key, "an inline output is at most 4096 bytes; use `display: download`"}
	}
	if !utf8.Valid(b) {
		return &PolicyIssue{"OD3", key, "an inline output is UTF-8 text; use `display: download` for binary"}
	}
	return nil
}

// PolicyRules returns the sorted distinct rule tags of a set of findings.
func PolicyRules(issues []PolicyIssue) []string {
	set := map[string]bool{}
	for _, i := range issues {
		set[i.Rule] = true
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
