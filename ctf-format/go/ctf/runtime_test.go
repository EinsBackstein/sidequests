package ctf

import (
	"strings"
	"testing"
	"time"
)

const testImage = "ghcr.io/ctf/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func txt(k string, v Value) Pair { return Pair{Key: Text(k), Val: v} }

func listRuntime() Value {
	port := func(n uint64) Value {
		return MapValue(txt("container", Uint(n)), txt("protocol", Text("tcp")))
	}
	return MapValue(
		txt("instancing", Text("per_team")),
		txt("ttl", Text("30m")),
		txt("containers", Array(
			MapValue(txt("name", Text("web")), txt("image", Text(testImage)),
				txt("ports", Array(port(8080))), txt("inject_seed", Bool(true))),
			MapValue(txt("name", Text("db")), txt("image", Text(testImage)),
				txt("ports", Array(port(5432)))),
		)),
		txt("routes", Array(MapValue(txt("name", Text("app")), txt("target_port", Uint(8080)), txt("primary", Bool(true))))),
		txt("empty_dir_mounts", Array(MapValue(
			txt("name", Text("scratch")), txt("size_limit", Text("64Mi")),
			txt("mounts", Array(MapValue(txt("container", Text("web")), txt("mount_path", Text("/tmp")))))))),
		txt("pvc", MapValue(txt("container", Text("db")), txt("mount_path", Text("/var/lib/data")))),
	)
}

func shorthandRuntime() Value {
	return MapValue(
		txt("image", Text(testImage)),
		txt("ports", Array(MapValue(txt("container", Uint(1337)), txt("protocol", Text("tcp"))))),
		txt("resources", MapValue(txt("cpu", Text("0.5")), txt("memory", Text("256Mi")), txt("pids", Uint(64)))),
		txt("instancing", Text("per_team")),
		txt("ttl", Text("30m")),
		txt("readiness", MapValue(txt("tcp", Uint(1337)), txt("timeout", Text("30s")))),
	)
}

func manifestWith(extra ...Pair) *Manifest {
	m := NewManifest()
	m.Set("spec", Uint(ManifestSpec))
	m.Set("id", Text("multi-pod"))
	m.Set("name", Text("Multi Pod"))
	m.Set("names", Array(Text("manifest")))
	for _, p := range extra {
		m.Set(p.Key.T, p.Val)
	}
	return m
}

func negotiated(rt Value) *Manifest {
	return manifestWith(txt("runtime", rt), txt("runtime_version", Uint(2)),
		txt("crit", Array(Text("runtime_version"))))
}

func ruleSet(issues []PolicyIssue) string { return strings.Join(PolicyRules(issues), ",") }

func TestShorthandProjectsToOneChallengeContainer(t *testing.T) {
	rt, ok := manifestWith(txt("runtime", shorthandRuntime())).Runtime()
	if !ok || len(rt.Containers) != 1 {
		t.Fatalf("projection = %+v ok=%v", rt, ok)
	}
	c := rt.Containers[0]
	if c.Name != "challenge" || c.Image != testImage || !c.InjectSeed || !c.InjectFlag || !c.ReadOnlyRootFilesystem {
		t.Fatalf("container = %+v", c)
	}
	if len(rt.Routes) != 1 || rt.Routes[0].Name != "app" || rt.Routes[0].TargetPort != 1337 || !rt.Routes[0].Primary {
		t.Fatalf("routes = %+v", rt.Routes)
	}
	if got := ruleSet(manifestWith(txt("runtime", shorthandRuntime())).CheckRuntime()); got != "" {
		t.Fatalf("a valid single-image runtime has findings: %s", got)
	}
}

func TestListRuntimeIsCleanAndOnlyOptedInContainersInject(t *testing.T) {
	m := negotiated(listRuntime())
	if got := ruleSet(m.CheckRuntime()); got != "" {
		t.Fatalf("findings on a valid runtime: %s", got)
	}
	rt, _ := m.Runtime()
	if len(rt.Containers) != 2 || !rt.Containers[0].InjectSeed || rt.Containers[1].InjectSeed {
		t.Fatalf("containers = %+v", rt.Containers)
	}
	if rt.Containers[0].InjectFlag || rt.Containers[1].InjectFlag {
		t.Fatalf("no container opted into the flag: %+v", rt.Containers)
	}
	if rt.PVC == nil || rt.PVC.Container != "db" {
		t.Fatalf("pvc = %+v", rt.PVC)
	}
}

func TestRuntimeRules(t *testing.T) {
	cases := []struct {
		name string
		rule string
		m    *Manifest
	}{
		{"not negotiated", "RT1", manifestWith(txt("runtime", listRuntime()))},
		{"mixed shapes", "RT2", negotiated(with(listRuntime(), []string{"image"}, Text("x")))},
		{"duplicate name", "RT3", negotiated(with(listRuntime(), []string{"containers", "1", "name"}, Text("web")))},
		{"tag", "P2", negotiated(with(listRuntime(), []string{"containers", "1", "image"}, Text("ghcr.io/a/b:1@sha256:"+strings.Repeat("a", 64))))},
		{"unpinned", "P1", negotiated(with(listRuntime(), []string{"containers", "1", "image"}, Text("ghcr.io/a/b")))},
		{"ctf env", "RT5", negotiated(with(listRuntime(), []string{"containers", "0", "env"}, MapValue(txt("CTF_FLAG", Text("x")))))},
		{"bad port", "RT6", negotiated(with(listRuntime(), []string{"containers", "0", "ports", "0", "container"}, Uint(0)))},
		{"two probes", "RT7", negotiated(with(listRuntime(), []string{"containers", "0", "readiness"}, MapValue(txt("tcp", Uint(8080)), txt("exec", MapValue(txt("command", Array(Text("x"))))))))},
		{"pids zero", "RT8", negotiated(with(listRuntime(), []string{"containers", "0", "resources"}, MapValue(txt("pids", Uint(0)))))},
		{"undeclared port", "RT10", negotiated(with(listRuntime(), []string{"routes", "0", "target_port"}, Uint(9999)))},
		{"no primary", "RT10", negotiated(with(listRuntime(), []string{"routes", "0", "primary"}, Bool(false)))},
		{"empty dir container", "RT11", negotiated(with(listRuntime(), []string{"empty_dir_mounts", "0", "mounts", "0", "container"}, Text("ghost")))},
		{"pvc container", "RT12", negotiated(with(listRuntime(), []string{"pvc", "container"}, Text("ghost")))},
		{"mount over flag", "RT13", negotiated(with(listRuntime(), []string{"pvc", "mount_path"}, Text("/ctf/flag")))},
		{"relative mount", "RT13", negotiated(with(listRuntime(), []string{"pvc", "mount_path"}, Text("data")))},
		{"list keys without containers", "RT2", manifestWith(txt("runtime", with(shorthandRuntime(), []string{"routes"}, Array())))},
	}
	for _, c := range cases {
		got := PolicyRules(c.m.CheckRuntime())
		found := false
		for _, r := range got {
			found = found || r == c.rule
		}
		if !found {
			t.Errorf("%s: want %s, got %v", c.name, c.rule, got)
		}
	}
}

func TestOutputDisplayRules(t *testing.T) {
	gen := func(visible bool, display string) *Manifest {
		return manifestWith(txt("generate", MapValue(
			txt("determinism", Text("strict")), txt("wasm", Text("gen.wasm")),
			txt("outputs", Array(MapValue(txt("name", Text("note")),
				txt("player_visible", Bool(visible)), txt("display", Text(display))))))))
	}
	if got := ruleSet(gen(true, "inline").CheckOutputDisplay()); got != "" {
		t.Fatalf("valid display: %s", got)
	}
	if got := ruleSet(gen(false, "download").CheckOutputDisplay()); got != "OD2" {
		t.Fatalf("hidden display: %s", got)
	}
	if got := ruleSet(gen(true, "popup").CheckOutputDisplay()); got != "OD1" {
		t.Fatalf("unknown display: %s", got)
	}
	if CheckInlineOutput("note", make([]byte, 4096)) != nil {
		t.Fatal("4096 bytes is within the inline limit")
	}
	if i := CheckInlineOutput("note", make([]byte, 4097)); i == nil || i.Rule != "OD3" {
		t.Fatalf("4097 bytes: %v", i)
	}
	if i := CheckInlineOutput("note", []byte{0xff, 0xfe}); i == nil || i.Rule != "OD3" {
		t.Fatalf("non-UTF-8: %v", i)
	}
}

func TestWriterStampsMinorFourOnlyWhenNegotiated(t *testing.T) {
	plain, err := WriteBundle(manifestWith(txt("runtime", shorthandRuntime())), nil, WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse(plain)
	if err != nil || b.Header.VersionMinor != VersionMinor {
		t.Fatalf("shorthand: %v minor=%d", err, b.Header.VersionMinor)
	}
	neg, err := WriteBundle(negotiated(listRuntime()), nil, WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err = Parse(neg)
	if err != nil || b.Header.VersionMinor != VersionMinorRuntimeV2 {
		t.Fatalf("negotiated: %v minor=%d", err, b.Header.VersionMinor)
	}
}

func TestRuntimeVersionRules(t *testing.T) {
	bad := manifestWith(txt("runtime", listRuntime()), txt("runtime_version", Uint(3)),
		txt("crit", Array(Text("runtime_version"))))
	if err := bad.validateLocal(); err == nil || !strings.Contains(err.Error(), "M26") {
		t.Fatalf("runtime_version 3: %v", err)
	}
	orphan := manifestWith(txt("runtime_version", Uint(2)), txt("crit", Array(Text("runtime_version"))))
	if err := orphan.validateLocal(); err == nil || !strings.Contains(err.Error(), "M27") {
		t.Fatalf("runtime_version without runtime: %v", err)
	}
}

// with returns v with the value at path replaced, or inserted when the last
// element is a map key that does not exist. Numeric path elements index arrays.
func with(v Value, path []string, val Value) Value { return replaceAt(v, path, &val) }

func replaceAt(v Value, path []string, val *Value) Value {
	if len(path) == 0 {
		if val == nil {
			return v
		}
		return *val
	}
	switch v.Kind {
	case ValueArray:
		i := 0
		for _, ch := range path[0] {
			i = i*10 + int(ch-'0')
		}
		out := append([]Value(nil), v.A...)
		out[i] = replaceAt(out[i], path[1:], val)
		return Value{Kind: ValueArray, A: out}
	case ValueMap:
		out := append([]Pair(nil), v.M...)
		for i := range out {
			if out[i].Key.T == path[0] {
				out[i].Val = replaceAt(out[i].Val, path[1:], val)
				return Value{Kind: ValueMap, M: out}
			}
		}
		out = append(out, Pair{Key: Text(path[0]), Val: replaceAt(Value{Kind: ValueMap}, path[1:], val)})
		return Value{Kind: ValueMap, M: out}
	}
	return v
}

// A hostile pod must not buy quadratic comparisons from the policy pass.
func TestLargePodIsCheckedInLinearTime(t *testing.T) {
	var cs []Value
	for i := 0; i < 50000; i++ {
		cs = append(cs, MapValue(
			txt("name", Text("c"+itoa(i))), txt("image", Text(testImage))))
	}
	rt := MapValue(
		txt("instancing", Text("shared")), txt("ttl", Text("30m")),
		txt("containers", Array(cs...)), txt("routes", Array()))
	start := time.Now()
	issues := negotiated(rt).CheckRuntime()
	if time.Since(start) > 5*time.Second {
		t.Fatalf("not linear: %v", time.Since(start))
	}
	found := false
	for _, i := range issues {
		found = found || i.Rule == "RT10"
	}
	if !found {
		t.Fatalf("expected RT10, got %v", PolicyRules(issues))
	}
}
