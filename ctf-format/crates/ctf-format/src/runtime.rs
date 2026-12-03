//! The multi-container runtime contract (ticket 99).
//!
//! Normative: `spec/SPEC.md` §7.6 (the `runtime` shape and rules RT1–RT13), §26 and
//! §31 (which containers receive the seed and the flag), and §29.1 (the descriptor's
//! `containers` and `routes`). The container reader still only *carries* `runtime`
//! (§7.6); everything here is the platform's policy layer, shared by `ctf pack` and
//! the read-time pass so the two cannot drift.
//!
//! Two shapes are valid:
//!
//! - **The single-image shorthand** of format 0.3: `image`, `ports`, `resources` and
//!   `readiness` at the top of `runtime`. It projects to one container named
//!   [`SHORTHAND_CONTAINER`] with one primary route [`SHORTHAND_ROUTE`], so a
//!   consumer reads one shape.
//! - **`containers[]`** (format 0.4): an ordered list, with `routes[]`,
//!   `empty_dir_mounts[]` and an optional `pvc`. It is negotiated by the top-level
//!   `runtime_version` key, which a writer lists in `crit` (RT1, §7.3).
//!
//! The functions here read a manifest [`Value`] and never trust it: a malformed
//! entry is reported, not panicked on, and projection skips what it cannot read so
//! validation is the only place a problem is named.

use std::collections::{BTreeMap, HashSet};

use serde::Serialize;

use crate::cbor::Value;
use crate::manifest::Manifest;
use crate::policy::{ImageRefError, PolicyIssue, check_image_ref};

/// The top-level manifest key that negotiates the container-list shape (RT1).
pub const RUNTIME_VERSION_KEY: &str = "runtime_version";

/// The one `runtime_version` this build understands. Absent means the 0.3
/// single-image shorthand.
pub const RUNTIME_VERSION: u64 = 2;

/// The container a single-image `runtime` projects to.
pub const SHORTHAND_CONTAINER: &str = "challenge";

/// The primary route a single-image `runtime` projects to.
pub const SHORTHAND_ROUTE: &str = "app";

/// A container may not mount over these: they are where §26 injects the seed and the
/// flag, so a writable volume at one would shadow the secret.
const RESERVED_MOUNTS: &[&str] = &["/ctf", "/ctf/seed", "/ctf/flag"];

/// The `runtime` keys that exist only in the container-list shape.
const V2_KEYS: &[&str] = &["containers", "routes", "empty_dir_mounts", "pvc"];

/// The single-image keys that move into each container in the list shape.
const SHORTHAND_KEYS: &[&str] = &["image", "ports", "resources", "readiness"];

// ---------------------------------------------------------------------------
// The projection every consumer reads.
// ---------------------------------------------------------------------------

/// One exposed port of a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerPort {
    /// Container port, `1..=65535`.
    pub container: u16,
    /// `tcp` or `udp`.
    pub protocol: String,
}

/// An HTTP readiness probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpProbe {
    /// Request path, starting with `/`.
    pub path: String,
    /// Port probed.
    pub port: u16,
}

/// An exec readiness probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecProbe {
    /// The command and its arguments.
    pub command: Vec<String>,
}

/// A container's readiness probe: exactly one of `http`, `tcp` or `exec` (RT7).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ContainerReadiness {
    /// HTTP probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpProbe>,
    /// TCP probe port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp: Option<u16>,
    /// Exec probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecProbe>,
    /// Probe timeout, e.g. `30s`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
}

/// A container's resource requests and limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ContainerResources {
    /// CPU request, e.g. `100m`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_request: Option<String>,
    /// CPU limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<String>,
    /// Memory request, e.g. `64Mi`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_request: Option<String>,
    /// Memory limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<String>,
    /// PID limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<u64>,
}

/// One container of the pod, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Container {
    /// `^[a-z0-9-]+$`, unique within the pod (RT3).
    pub name: String,
    /// Digest-pinned image (P1–P3).
    pub image: String,
    /// Static arguments.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Static, non-secret environment; no `CTF_` prefix (RT5).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Exposed ports.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<ContainerPort>,
    /// Readiness probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness: Option<ContainerReadiness>,
    /// Resources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ContainerResources>,
    /// Whether the root filesystem is read-only. Absent in the manifest means `true`.
    pub read_only_root_filesystem: bool,
    /// Whether this container receives `/ctf/flag` and `CTF_FLAG` (§26).
    pub inject_flag: bool,
    /// Whether this container receives `/ctf/seed` and `CTF_SEED` (§26).
    ///
    /// `CTF_SEED` is flag-equivalent (§22.3): the flag is a pure function of the
    /// seed, so this is the opt-in for the flag as much as `inject_flag` is.
    pub inject_seed: bool,
}

/// One HTTP origin the platform exposes for an instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    /// `^[a-z0-9_]+$`, unique (RT10).
    pub name: String,
    /// A port some container declares.
    pub target_port: u16,
    /// Whether this is the instance's primary origin.
    pub primary: bool,
}

/// Where a container mounts a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mount {
    /// A declared container name.
    pub container: String,
    /// An absolute path (RT13).
    pub mount_path: String,
}

/// A scratch volume shared by the containers that mount it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmptyDirMount {
    /// `^[a-z0-9-]+$`, unique (RT11).
    pub name: String,
    /// Size limit, e.g. `64Mi`.
    pub size_limit: String,
    /// Who mounts it, and where.
    pub mounts: Vec<Mount>,
}

/// The one persistent volume an instance may have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pvc {
    /// Requested size, e.g. `1Gi`. Absent means the platform's own default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// A declared container name.
    pub container: String,
    /// An absolute path (RT13).
    pub mount_path: String,
}

/// A manifest's runtime, in the one shape a consumer reads.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Runtime {
    /// The pod's containers, in order.
    pub containers: Vec<Container>,
    /// The pod's routes.
    pub routes: Vec<Route>,
    /// Scratch volumes.
    pub empty_dir_mounts: Vec<EmptyDirMount>,
    /// The persistent volume, if any.
    pub pvc: Option<Pvc>,
}

/// Whether `runtime` uses a key that exists only in the container-list shape.
pub fn uses_container_list(runtime: &Value) -> bool {
    V2_KEYS.iter().any(|k| runtime.get(k).is_some())
}

/// Project a manifest's `runtime` declaration. `None` when the manifest has none.
///
/// A single-image `runtime` becomes one container named `challenge` with the primary
/// route `app` on its first port. Its container injects both the seed and the flag,
/// because format 0.3's §26 injected both into the one container there was; the
/// shorthand therefore means exactly what it always meant.
pub fn project(manifest: &Manifest) -> Option<Runtime> {
    manifest.declaration("runtime").map(project_value)
}

/// [`project`] over a bare `runtime` value.
pub fn project_value(runtime: &Value) -> Runtime {
    if runtime.get("containers").is_some() {
        return project_list(runtime);
    }
    let Some(image) = runtime.get("image").and_then(Value::as_text) else {
        return Runtime::default();
    };
    let ports = ports_of(runtime.get("ports"));
    let resources = runtime.get("resources").map(|r| ContainerResources {
        cpu_limit: r.get("cpu").and_then(Value::as_text).map(str::to_owned),
        memory_limit: r.get("memory").and_then(Value::as_text).map(str::to_owned),
        pids: r.get("pids").and_then(Value::as_uint),
        ..ContainerResources::default()
    });
    let readiness = runtime.get("readiness").map(|r| ContainerReadiness {
        tcp: r.get("tcp").and_then(port_of),
        timeout: r.get("timeout").and_then(Value::as_text).map(str::to_owned),
        ..ContainerReadiness::default()
    });
    let routes = ports
        .first()
        .map(|p| Route {
            name: SHORTHAND_ROUTE.to_owned(),
            target_port: p.container,
            primary: true,
        })
        .into_iter()
        .collect();
    Runtime {
        containers: vec![Container {
            name: SHORTHAND_CONTAINER.to_owned(),
            image: image.to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            ports,
            readiness,
            resources,
            read_only_root_filesystem: true,
            inject_flag: true,
            inject_seed: true,
        }],
        routes,
        empty_dir_mounts: Vec::new(),
        pvc: None,
    }
}

fn project_list(runtime: &Value) -> Runtime {
    let containers = array_of(runtime.get("containers"))
        .iter()
        .filter_map(project_container)
        .collect();
    let routes = array_of(runtime.get("routes"))
        .iter()
        .filter_map(|r| {
            Some(Route {
                name: r.get("name").and_then(Value::as_text)?.to_owned(),
                target_port: r.get("target_port").and_then(port_of)?,
                primary: bool_of(r.get("primary")).unwrap_or(false),
            })
        })
        .collect();
    let empty_dir_mounts = array_of(runtime.get("empty_dir_mounts"))
        .iter()
        .filter_map(|e| {
            Some(EmptyDirMount {
                name: e.get("name").and_then(Value::as_text)?.to_owned(),
                size_limit: e.get("size_limit").and_then(Value::as_text)?.to_owned(),
                mounts: array_of(e.get("mounts"))
                    .iter()
                    .filter_map(|m| {
                        Some(Mount {
                            container: m.get("container").and_then(Value::as_text)?.to_owned(),
                            mount_path: m.get("mount_path").and_then(Value::as_text)?.to_owned(),
                        })
                    })
                    .collect(),
            })
        })
        .collect();
    let pvc = runtime.get("pvc").and_then(|p| {
        Some(Pvc {
            size: p.get("size").and_then(Value::as_text).map(str::to_owned),
            container: p.get("container").and_then(Value::as_text)?.to_owned(),
            mount_path: p.get("mount_path").and_then(Value::as_text)?.to_owned(),
        })
    });
    Runtime {
        containers,
        routes,
        empty_dir_mounts,
        pvc,
    }
}

fn project_container(c: &Value) -> Option<Container> {
    let readiness = c.get("readiness").map(|r| ContainerReadiness {
        http: r.get("http").and_then(|h| {
            Some(HttpProbe {
                path: h.get("path").and_then(Value::as_text)?.to_owned(),
                port: h.get("port").and_then(port_of)?,
            })
        }),
        tcp: r.get("tcp").and_then(port_of),
        exec: r.get("exec").map(|e| ExecProbe {
            command: texts_of(e.get("command")),
        }),
        timeout: r.get("timeout").and_then(Value::as_text).map(str::to_owned),
    });
    let resources = c.get("resources").map(|r| ContainerResources {
        cpu_request: text_of(r.get("cpu_request")),
        cpu_limit: text_of(r.get("cpu_limit")),
        memory_request: text_of(r.get("memory_request")),
        memory_limit: text_of(r.get("memory_limit")),
        pids: r.get("pids").and_then(Value::as_uint),
    });
    let env = c
        .get("env")
        .and_then(Value::as_map)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|(k, v)| Some((k.as_text()?.to_owned(), v.as_text()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    Some(Container {
        name: c.get("name").and_then(Value::as_text)?.to_owned(),
        image: c.get("image").and_then(Value::as_text)?.to_owned(),
        args: texts_of(c.get("args")),
        env,
        ports: ports_of(c.get("ports")),
        readiness,
        resources,
        read_only_root_filesystem: bool_of(c.get("read_only_root_filesystem")).unwrap_or(true),
        inject_flag: bool_of(c.get("inject_flag")).unwrap_or(false),
        inject_seed: bool_of(c.get("inject_seed")).unwrap_or(false),
    })
}

// ---------------------------------------------------------------------------
// Small readers over `Value`.
// ---------------------------------------------------------------------------

fn array_of(v: Option<&Value>) -> &[Value] {
    v.and_then(Value::as_array).unwrap_or(&[])
}

fn texts_of(v: Option<&Value>) -> Vec<String> {
    array_of(v)
        .iter()
        .filter_map(|t| t.as_text().map(str::to_owned))
        .collect()
}

fn text_of(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_text).map(str::to_owned)
}

fn bool_of(v: Option<&Value>) -> Option<bool> {
    match v {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// A port in `1..=65535`.
fn port_of(v: &Value) -> Option<u16> {
    v.as_uint()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0)
}

fn ports_of(v: Option<&Value>) -> Vec<ContainerPort> {
    array_of(v)
        .iter()
        .filter_map(|p| {
            Some(ContainerPort {
                container: p.get("container").and_then(port_of)?,
                protocol: p.get("protocol").and_then(Value::as_text)?.to_owned(),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Validation: RT1–RT13.
// ---------------------------------------------------------------------------

/// `^[a-z0-9-]+$` (container and volume names) or, with `underscore`, `^[a-z0-9_]+$`
/// (route names).
fn name_ok(s: &str, underscore: bool) -> bool {
    let extra = if underscore { b'_' } else { b'-' };
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == extra)
}

/// An environment variable name a container runtime accepts.
fn env_name_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Why `path` is not an acceptable mount path, if it is not (RT13).
pub fn mount_path_problem(path: &str) -> Option<&'static str> {
    if path.is_empty() || !path.starts_with('/') {
        return Some("must be an absolute path");
    }
    if path.len() > crate::manifest::MAX_PATH_LEN {
        return Some("is longer than 4096 bytes");
    }
    if path == "/" {
        return Some("must not mount over the filesystem root");
    }
    if path.chars().any(|c| c.is_control()) {
        return Some("must not contain a control character");
    }
    for component in path.split('/').skip(1) {
        if component.is_empty() || component == "." || component == ".." {
            return Some("must be normalised: no empty, `.`, or `..` component");
        }
    }
    for reserved in RESERVED_MOUNTS {
        let under = path
            .strip_prefix(reserved)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        // `/ctf` itself is reserved, and so is everything under the two injected
        // paths; `/ctf/data` and other siblings stay available to the generator.
        let blocked = path == *reserved || (*reserved != "/ctf" && under);
        if blocked {
            return Some(
                "must not be `/ctf`, `/ctf/seed` or `/ctf/flag`, nor lie beneath the injected \
                 paths (spec §26)",
            );
        }
    }
    None
}

fn image_rule(e: ImageRefError) -> &'static str {
    match e {
        ImageRefError::Tagged => "P2",
        ImageRefError::Empty | ImageRefError::MissingDigest | ImageRefError::BadDigest => "P1",
    }
}

/// Check the whole manifest's runtime negotiation and shape: RT1–RT13.
pub fn check_manifest_runtime(manifest: &Manifest) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    let Some(runtime) = manifest.declaration("runtime") else {
        return issues;
    };
    if uses_container_list(runtime) {
        issues.extend(check_negotiation(manifest.value()));
    }
    issues.extend(check_runtime(runtime));
    issues
}

/// RT1: a runtime that uses the container-list keys is accompanied by
/// `runtime_version = 2` and names it in `crit`, so a 0.3 reader refuses it (§7.3).
pub fn check_negotiation(manifest: &Value) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    if manifest.get(RUNTIME_VERSION_KEY).and_then(Value::as_uint) != Some(RUNTIME_VERSION) {
        issues.push(PolicyIssue::tagged(
            "RT1",
            RUNTIME_VERSION_KEY,
            "a runtime that declares `containers`, `routes`, `empty_dir_mounts` or `pvc` needs \
             `runtime_version: 2`",
        ));
    }
    let critical = manifest
        .get("crit")
        .and_then(Value::as_array)
        .is_some_and(|c| c.iter().any(|e| e.as_text() == Some(RUNTIME_VERSION_KEY)));
    if !critical {
        issues.push(PolicyIssue::tagged(
            "RT1",
            "crit",
            "a container-list runtime must name `runtime_version` in `crit`, so a reader that \
             predates it refuses the file instead of ignoring the containers",
        ));
    }
    issues
}

/// RT2–RT13 over a bare `runtime` value. The negotiation (RT1) is a manifest-level
/// rule and is checked by [`check_negotiation`].
pub fn check_runtime(runtime: &Value) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    let tag = |rule: &'static str, key: String, msg: &str| PolicyIssue::tagged(rule, key, msg);
    if runtime.as_map().is_none() {
        issues.push(tag("RT2", "runtime".into(), "must be a map"));
        return issues;
    }

    let Some(containers) = runtime.get("containers") else {
        // The single-image shorthand: the 0.3 rules apply, and none of the list
        // keys may appear without `containers`.
        for key in V2_KEYS.iter().filter(|k| **k != "containers") {
            if runtime.get(key).is_some() {
                issues.push(tag(
                    "RT2",
                    format!("runtime.{key}"),
                    "is only valid together with `runtime.containers`",
                ));
            }
        }
        return issues;
    };

    // The list shape. `instancing` and `ttl` stay at the top of `runtime`.
    for key in SHORTHAND_KEYS {
        if runtime.get(key).is_some() {
            issues.push(tag(
                "RT2",
                format!("runtime.{key}"),
                "belongs inside each container when `containers` is declared",
            ));
        }
    }
    if !matches!(
        runtime.get("instancing").and_then(Value::as_text),
        Some("shared" | "per_team")
    ) {
        issues.push(tag(
            "RT2",
            "runtime.instancing".into(),
            "must be `shared` or `per_team`",
        ));
    }
    if runtime
        .get("ttl")
        .and_then(Value::as_text)
        .is_none_or(str::is_empty)
    {
        issues.push(tag(
            "RT2",
            "runtime.ttl".into(),
            "must be a non-empty text value",
        ));
    }

    let list = containers.as_array().unwrap_or(&[]);
    if list.is_empty() {
        issues.push(tag(
            "RT3",
            "runtime.containers".into(),
            "must be a non-empty array",
        ));
    }

    // Sets, not vectors: a hostile pod may declare a million containers, and a
    // linear `contains` per entry would buy quadratic comparisons (manifest.rs, M16).
    let mut names: HashSet<&str> = HashSet::new();
    let mut declared_ports: HashSet<u16> = HashSet::new();
    for (i, c) in list.iter().enumerate() {
        check_container(c, i, &mut names, &mut declared_ports, &mut issues);
    }

    check_routes(runtime, &declared_ports, &mut issues);
    check_volumes(runtime, &names, &mut issues);
    issues
}

fn check_container<'a>(
    c: &'a Value,
    i: usize,
    names: &mut HashSet<&'a str>,
    declared_ports: &mut HashSet<u16>,
    issues: &mut Vec<PolicyIssue>,
) {
    let key = |field: &str| format!("runtime.containers[{i}].{field}");
    if c.as_map().is_none() {
        issues.push(PolicyIssue::tagged("RT3", key(""), "must be a map"));
        return;
    }

    match c.get("name").and_then(Value::as_text) {
        Some(n) if name_ok(n, false) => {
            if !names.insert(n) {
                issues.push(PolicyIssue::tagged("RT3", key("name"), "is not unique"));
            }
        }
        _ => issues.push(PolicyIssue::tagged(
            "RT3",
            key("name"),
            "must be text matching ^[a-z0-9-]+$",
        )),
    }

    match c.get("image").and_then(Value::as_text) {
        Some(image) => {
            if let Err(e) = check_image_ref(image) {
                issues.push(PolicyIssue::tagged(
                    image_rule(e),
                    key("image"),
                    e.to_string(),
                ));
            }
        }
        None => issues.push(PolicyIssue::tagged(
            "P1",
            key("image"),
            "a container needs a digest-pinned `image`",
        )),
    }

    if let Some(args) = c.get("args")
        && !args
            .as_array()
            .is_some_and(|a| a.iter().all(|x| x.as_text().is_some()))
    {
        issues.push(PolicyIssue::tagged(
            "RT5",
            key("args"),
            "must be an array of text",
        ));
    }
    if let Some(env) = c.get("env") {
        match env.as_map() {
            None => issues.push(PolicyIssue::tagged("RT5", key("env"), "must be a map")),
            Some(entries) => {
                for (k, v) in entries {
                    let valid = k.as_text().is_some_and(env_name_ok) && v.as_text().is_some();
                    if !valid {
                        issues.push(PolicyIssue::tagged(
                            "RT5",
                            key("env"),
                            "entries must map a valid variable name to text",
                        ));
                    } else if k.as_text().is_some_and(|n| n.starts_with("CTF_")) {
                        issues.push(PolicyIssue::tagged(
                            "RT5",
                            key("env"),
                            "must not set a `CTF_`-prefixed variable: the platform owns that \
                             namespace (spec §26)",
                        ));
                    }
                }
            }
        }
    }

    if let Some(ports) = c.get("ports") {
        match ports.as_array() {
            None => issues.push(PolicyIssue::tagged("RT6", key("ports"), "must be an array")),
            Some(list) => {
                let mut seen: HashSet<(u16, &str)> = HashSet::new();
                for (j, p) in list.iter().enumerate() {
                    let port = p.get("container").and_then(port_of);
                    let proto = p.get("protocol").and_then(Value::as_text);
                    match (port, proto) {
                        (Some(port), Some(proto @ ("tcp" | "udp"))) => {
                            if !seen.insert((port, proto)) {
                                issues.push(PolicyIssue::tagged(
                                    "RT6",
                                    key(&format!("ports[{j}]")),
                                    "duplicates a port of this container",
                                ));
                            }
                            declared_ports.insert(port);
                        }
                        _ => issues.push(PolicyIssue::tagged(
                            "RT6",
                            key(&format!("ports[{j}]")),
                            "needs a `container` port in 1..=65535 and a `protocol` of tcp or udp",
                        )),
                    }
                }
            }
        }
    }

    if let Some(r) = c.get("readiness") {
        check_readiness(r, &key("readiness"), issues);
    }
    if let Some(r) = c.get("resources") {
        check_resources(r, &key("resources"), issues);
    }
    for field in ["read_only_root_filesystem", "inject_flag", "inject_seed"] {
        if let Some(v) = c.get(field)
            && bool_of(Some(v)).is_none()
        {
            issues.push(PolicyIssue::tagged("RT9", key(field), "must be a boolean"));
        }
    }
}

fn check_readiness(r: &Value, key: &str, issues: &mut Vec<PolicyIssue>) {
    let present = ["http", "tcp", "exec"]
        .iter()
        .filter(|k| r.get(k).is_some())
        .count();
    if present != 1 {
        issues.push(PolicyIssue::tagged(
            "RT7",
            key,
            "must declare exactly one of `http`, `tcp` or `exec`",
        ));
    }
    if let Some(http) = r.get("http") {
        let path_ok = http
            .get("path")
            .and_then(Value::as_text)
            .is_some_and(|p| p.starts_with('/'));
        if !path_ok || http.get("port").and_then(port_of).is_none() {
            issues.push(PolicyIssue::tagged(
                "RT7",
                format!("{key}.http"),
                "needs a `path` starting with `/` and a `port` in 1..=65535",
            ));
        }
    }
    if let Some(tcp) = r.get("tcp")
        && port_of(tcp).is_none()
    {
        issues.push(PolicyIssue::tagged(
            "RT7",
            format!("{key}.tcp"),
            "must be a port in 1..=65535",
        ));
    }
    if let Some(exec) = r.get("exec") {
        let command = exec.get("command").and_then(Value::as_array);
        let ok = command.is_some_and(|c| {
            !c.is_empty() && c.iter().all(|x| x.as_text().is_some_and(|t| !t.is_empty()))
        });
        if !ok {
            issues.push(PolicyIssue::tagged(
                "RT7",
                format!("{key}.exec"),
                "needs a non-empty `command` array of non-empty text",
            ));
        }
    }
    if let Some(t) = r.get("timeout")
        && t.as_text().is_none_or(str::is_empty)
    {
        issues.push(PolicyIssue::tagged(
            "RT7",
            format!("{key}.timeout"),
            "must be non-empty text",
        ));
    }
}

fn check_resources(r: &Value, key: &str, issues: &mut Vec<PolicyIssue>) {
    for field in ["cpu_request", "cpu_limit", "memory_request", "memory_limit"] {
        if let Some(v) = r.get(field)
            && v.as_text().is_none_or(str::is_empty)
        {
            issues.push(PolicyIssue::tagged(
                "RT8",
                format!("{key}.{field}"),
                "must be non-empty text",
            ));
        }
    }
    if let Some(pids) = r.get("pids")
        && pids.as_uint().is_none_or(|n| n == 0)
    {
        issues.push(PolicyIssue::tagged(
            "RT8",
            format!("{key}.pids"),
            "must be an integer of at least 1",
        ));
    }
}

fn check_routes(runtime: &Value, declared_ports: &HashSet<u16>, issues: &mut Vec<PolicyIssue>) {
    let routes = runtime
        .get("routes")
        .and_then(Value::as_array)
        .unwrap_or(&[]);
    if routes.is_empty() {
        issues.push(PolicyIssue::tagged(
            "RT10",
            "runtime.routes",
            "a container-list runtime declares at least one route",
        ));
        return;
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut primary = false;
    for (i, r) in routes.iter().enumerate() {
        let key = |field: &str| format!("runtime.routes[{i}].{field}");
        match r.get("name").and_then(Value::as_text) {
            Some(n) if name_ok(n, true) => {
                if !seen.insert(n) {
                    issues.push(PolicyIssue::tagged("RT10", key("name"), "is not unique"));
                }
            }
            _ => issues.push(PolicyIssue::tagged(
                "RT10",
                key("name"),
                "must be text matching ^[a-z0-9_]+$",
            )),
        }
        match r.get("target_port").and_then(port_of) {
            Some(p) if declared_ports.contains(&p) => {}
            Some(_) => issues.push(PolicyIssue::tagged(
                "RT10",
                key("target_port"),
                "is not a port any container declares",
            )),
            None => issues.push(PolicyIssue::tagged(
                "RT10",
                key("target_port"),
                "must be a port in 1..=65535",
            )),
        }
        match r.get("primary") {
            None => {}
            Some(Value::Bool(b)) => primary |= *b,
            Some(_) => issues.push(PolicyIssue::tagged(
                "RT10",
                key("primary"),
                "must be a boolean",
            )),
        }
    }
    if !primary {
        issues.push(PolicyIssue::tagged(
            "RT10",
            "runtime.routes",
            "at least one route must be `primary`",
        ));
    }
}

/// One `{container, mount_path}` pair (RT11/RT12 for the container, RT13 for the
/// path), recorded in `mounted` so the same path is not mounted twice in a container.
fn check_mount<'a>(
    c: &'a Value,
    key: &str,
    rule: &'static str,
    containers: &HashSet<&str>,
    mounted: &mut HashSet<(&'a str, &'a str)>,
    issues: &mut Vec<PolicyIssue>,
) {
    let name = c.get("container").and_then(Value::as_text);
    let path = c.get("mount_path").and_then(Value::as_text);
    let Some(name) = name.filter(|n| containers.contains(n)) else {
        issues.push(PolicyIssue::tagged(
            rule,
            format!("{key}.container"),
            "must name a declared container",
        ));
        return;
    };
    let Some(path) = path else {
        issues.push(PolicyIssue::tagged(
            "RT13",
            format!("{key}.mount_path"),
            "is required and must be text",
        ));
        return;
    };
    if let Some(why) = mount_path_problem(path) {
        issues.push(PolicyIssue::tagged(
            "RT13",
            format!("{key}.mount_path"),
            why,
        ));
    } else if !mounted.insert((name, path)) {
        issues.push(PolicyIssue::tagged(
            "RT13",
            format!("{key}.mount_path"),
            "is already mounted in this container",
        ));
    }
}

fn check_volumes(runtime: &Value, containers: &HashSet<&str>, issues: &mut Vec<PolicyIssue>) {
    // (container, path) pairs already mounted, across empty-dirs and the pvc.
    let mut mounted: HashSet<(&str, &str)> = HashSet::new();

    if let Some(dirs) = runtime.get("empty_dir_mounts") {
        let list = dirs.as_array().unwrap_or(&[]);
        let mut seen: HashSet<&str> = HashSet::new();
        if dirs.as_array().is_none() {
            issues.push(PolicyIssue::tagged(
                "RT11",
                "runtime.empty_dir_mounts",
                "must be an array",
            ));
        }
        for (i, d) in list.iter().enumerate() {
            let key = format!("runtime.empty_dir_mounts[{i}]");
            match d.get("name").and_then(Value::as_text) {
                Some(n) if name_ok(n, false) => {
                    if !seen.insert(n) {
                        issues.push(PolicyIssue::tagged(
                            "RT11",
                            format!("{key}.name"),
                            "is not unique",
                        ));
                    }
                }
                _ => issues.push(PolicyIssue::tagged(
                    "RT11",
                    format!("{key}.name"),
                    "must be text matching ^[a-z0-9-]+$",
                )),
            }
            if d.get("size_limit")
                .and_then(Value::as_text)
                .is_none_or(str::is_empty)
            {
                issues.push(PolicyIssue::tagged(
                    "RT11",
                    format!("{key}.size_limit"),
                    "must be non-empty text",
                ));
            }
            let mounts = d.get("mounts").and_then(Value::as_array).unwrap_or(&[]);
            if mounts.is_empty() {
                issues.push(PolicyIssue::tagged(
                    "RT11",
                    format!("{key}.mounts"),
                    "must be a non-empty array",
                ));
            }
            for (j, m) in mounts.iter().enumerate() {
                check_mount(
                    m,
                    &format!("{key}.mounts[{j}]"),
                    "RT11",
                    containers,
                    &mut mounted,
                    issues,
                );
            }
        }
    }

    if let Some(pvc) = runtime.get("pvc") {
        if pvc.as_map().is_none() {
            issues.push(PolicyIssue::tagged("RT12", "runtime.pvc", "must be a map"));
        } else {
            if let Some(size) = pvc.get("size")
                && size.as_text().is_none_or(str::is_empty)
            {
                issues.push(PolicyIssue::tagged(
                    "RT12",
                    "runtime.pvc.size",
                    "must be non-empty text",
                ));
            }
            check_mount(pvc, "runtime.pvc", "RT12", containers, &mut mounted, issues);
        }
    }
}

// ---------------------------------------------------------------------------
// Generated-output display: OD1–OD3.
// ---------------------------------------------------------------------------

/// The most an `inline` output may carry: 4 KiB.
pub const MAX_INLINE_OUTPUT: usize = 4096;

/// OD1/OD2 over a manifest's `generate.outputs[].display`.
pub fn check_output_display(manifest: &Manifest) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    let outputs = manifest
        .declaration("generate")
        .and_then(|g| g.get("outputs"))
        .and_then(Value::as_array)
        .unwrap_or(&[]);
    for (i, o) in outputs.iter().enumerate() {
        let Some(display) = o.get("display") else {
            continue;
        };
        let key = format!("generate.outputs[{i}].display");
        if !matches!(display.as_text(), Some("inline" | "download")) {
            issues.push(PolicyIssue::tagged(
                "OD1",
                key.clone(),
                "must be `inline` or `download`",
            ));
        }
        if bool_of(o.get("player_visible")) != Some(true) {
            issues.push(PolicyIssue::tagged(
                "OD2",
                key,
                "requires a player-visible output",
            ));
        }
    }
    issues
}

/// OD3: an `inline` output is UTF-8 and at most [`MAX_INLINE_OUTPUT`] bytes.
///
/// The bytes only exist once a generator has run, so this is the check the gate and
/// the platform apply to a produced output, not one a manifest reader can make.
pub fn check_inline_output(name: &str, bytes: &[u8]) -> Option<PolicyIssue> {
    if bytes.len() > MAX_INLINE_OUTPUT {
        return Some(PolicyIssue::tagged(
            "OD3",
            format!("generate.outputs[{name}]"),
            "an inline output is at most 4096 bytes; use `display: download`",
        ));
    }
    if core::str::from_utf8(bytes).is_err() {
        return Some(PolicyIssue::tagged(
            "OD3",
            format!("generate.outputs[{name}]"),
            "an inline output is UTF-8 text; use `display: download` for binary",
        ));
    }
    None
}
