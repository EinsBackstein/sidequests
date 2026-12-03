//! The multi-container runtime contract (ticket 99, spec §7.6 RT1–RT13).
//!
//! Every rule has a rejecting case that names its tag, the shorthand still projects
//! to one container, and a bundle that negotiates the list shape is stamped 0.4 and
//! refused by a reader that does not implement `runtime_version`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use ctf_format::authoring::ChallengeDoc;
use ctf_format::{Bundle, Manifest, pack, policy, runtime};

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn list_yaml() -> String {
    format!(
        r#"
spec: 1
id: multi-pod
name: "Multi Pod"
runtime:
  instancing: per_team
  ttl: 30m
  containers:
    - name: web
      image: "ghcr.io/ctf/web@{DIGEST}"
      env: {{ MODE: prod }}
      args: ["--serve"]
      ports: [{{ container: 8080, protocol: tcp }}]
      readiness: {{ http: {{ path: /healthz, port: 8080 }}, timeout: 30s }}
      resources: {{ cpu_request: 100m, cpu_limit: 500m, memory_request: 64Mi, memory_limit: 128Mi, pids: 64 }}
      inject_seed: true
    - name: db
      image: "ghcr.io/ctf/db@{DIGEST}"
      ports: [{{ container: 5432, protocol: tcp }}]
      readiness: {{ exec: {{ command: [pg_isready] }} }}
      read_only_root_filesystem: false
  routes:
    - {{ name: app, target_port: 8080, primary: true }}
    - {{ name: admin_panel, target_port: 5432 }}
  empty_dir_mounts:
    - name: scratch
      size_limit: 64Mi
      mounts:
        - {{ container: web, mount_path: /tmp }}
        - {{ container: db, mount_path: /var/tmp }}
  pvc:
    size: 1Gi
    container: db
    mount_path: /var/lib/data
"#
    )
}

fn single_yaml() -> String {
    format!(
        r#"
spec: 1
id: baby-rop
name: "Baby ROP"
runtime:
  image: "ghcr.io/ctf/baby-rop@{DIGEST}"
  ports: [{{ container: 1337, protocol: tcp }}]
  resources: {{ cpu: "0.5", memory: "256Mi", pids: 64 }}
  instancing: per_team
  ttl: 30m
  readiness: {{ tcp: 1337, timeout: 30s }}
"#
    )
}

/// The rule tags `validate` reports for a document.
fn rules(yaml: &str) -> Vec<&'static str> {
    let doc = ChallengeDoc::from_yaml(yaml).unwrap();
    doc.validate().iter().filter_map(|i| i.rule()).collect()
}

fn broken(from: &str, to: &str) -> String {
    let yaml = list_yaml();
    assert!(yaml.contains(from), "fixture lost `{from}`");
    yaml.replacen(from, to, 1)
}

#[test]
fn the_list_shape_is_valid_and_projects_as_written() {
    let doc = ChallengeDoc::from_yaml(&list_yaml()).unwrap();
    assert!(doc.errors().is_empty(), "{:?}", doc.errors());
    let descriptor = pack::descriptor_for(&doc).unwrap();
    let names: Vec<&str> = descriptor
        .containers
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["web", "db"]);
    assert!(descriptor.containers[0].inject_seed);
    assert!(!descriptor.containers[0].inject_flag);
    assert!(!descriptor.containers[1].inject_seed);
    assert!(descriptor.containers[0].read_only_root_filesystem);
    assert!(!descriptor.containers[1].read_only_root_filesystem);
    assert_eq!(descriptor.routes.len(), 2);
    assert_eq!(descriptor.empty_dir_mounts[0].mounts.len(), 2);
    assert_eq!(descriptor.pvc.as_ref().unwrap().container, "db");
    // The 0.3 flat fields do not exist in this shape.
    assert!(descriptor.image.is_none() && descriptor.port.is_none());
}

#[test]
fn a_single_image_runtime_projects_to_one_challenge_container_with_an_app_route() {
    let doc = ChallengeDoc::from_yaml(&single_yaml()).unwrap();
    let descriptor = pack::descriptor_for(&doc).unwrap();
    assert_eq!(descriptor.containers.len(), 1);
    let c = &descriptor.containers[0];
    assert_eq!(c.name, runtime::SHORTHAND_CONTAINER);
    assert_eq!(c.name, "challenge");
    assert!(c.image.ends_with(DIGEST));
    assert_eq!(c.ports[0].container, 1337);
    assert!(c.read_only_root_filesystem);
    // 0.3 injected the seed and flag into the one container; the shorthand keeps that.
    assert!(c.inject_seed && c.inject_flag);
    assert_eq!(descriptor.routes.len(), 1);
    assert_eq!(descriptor.routes[0].name, "app");
    assert_eq!(descriptor.routes[0].target_port, 1337);
    assert!(descriptor.routes[0].primary);
    // The flat 0.3 fields are unchanged.
    assert_eq!(descriptor.port, Some(1337));
}

#[test]
fn a_single_image_bundle_is_not_negotiated_and_keeps_minor_3() {
    let doc = ChallengeDoc::from_yaml(&single_yaml()).unwrap();
    let (bytes, _) = pack::pack_with_descriptor(&doc, 1).unwrap();
    let bundle = Bundle::parse(&bytes).unwrap();
    assert_eq!(bundle.header.version_minor, ctf_format::VERSION_MINOR);
    assert!(
        bundle
            .manifest
            .value()
            .get(runtime::RUNTIME_VERSION_KEY)
            .is_none()
    );
    assert!(bundle.manifest.value().get("crit").is_none());
}

#[test]
fn a_list_bundle_negotiates_runtime_version_and_is_stamped_0_4() {
    let doc = ChallengeDoc::from_yaml(&list_yaml()).unwrap();
    let (bytes, _) = pack::pack_with_descriptor(&doc, 1).unwrap();
    let bundle = Bundle::parse(&bytes).unwrap();
    assert_eq!(
        bundle.header.version_minor,
        ctf_format::VERSION_MINOR_RUNTIME_V2
    );
    let value = bundle.manifest.value();
    assert_eq!(value.get("runtime_version").unwrap().as_uint(), Some(2));
    let crit: Vec<&str> = value
        .get("crit")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_text())
        .collect();
    assert_eq!(crit, ["runtime_version"]);
    // Read time: the manifest the pack produced passes every runtime rule.
    assert!(policy::check_manifest(&bundle.manifest).is_empty());
    let projected = runtime::project(&bundle.manifest).unwrap();
    assert_eq!(projected.containers.len(), 2);
}

#[test]
fn paths_and_runtime_version_share_one_crit_array() {
    let yaml = format!(
        "{}artifacts:\n  - {{ name: a, source: Cargo.toml, path: src/a.txt }}\n",
        list_yaml()
    );
    let doc = ChallengeDoc::from_yaml(&yaml).unwrap();
    let (bytes, _) =
        pack::pack_with_descriptor_root(&doc, 1, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .unwrap();
    let bundle = Bundle::parse(&bytes).unwrap();
    let crit: Vec<&str> = bundle
        .manifest
        .value()
        .get("crit")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_text())
        .collect();
    assert_eq!(crit, ["paths", "runtime_version"]);
}

#[test]
fn m26_an_unknown_runtime_version_is_refused() {
    let doc = ChallengeDoc::from_yaml(&list_yaml()).unwrap();
    let manifest = pack::manifest_for(&doc).unwrap();
    let bytes = manifest.encode().unwrap();
    // Re-decode through the reader with the version bumped to a value it does not
    // implement: `runtime_version: 3` is a hard reject, not a carried key.
    let mut value = ctf_format::cbor::Value::decode(&bytes).unwrap();
    if let ctf_format::cbor::Value::Map(entries) = &mut value {
        for (k, v) in entries.iter_mut() {
            if k.as_text() == Some("runtime_version") {
                *v = ctf_format::cbor::Value::Uint(3);
            }
        }
    }
    assert!(Manifest::decode(&value.encode().unwrap()).is_err());
}

#[test]
fn rt1_a_list_runtime_without_negotiation_is_reported() {
    let doc = ChallengeDoc::from_yaml(&list_yaml()).unwrap();
    let manifest = pack::manifest_for(&doc).unwrap();
    let mut value = manifest.value().clone();
    if let ctf_format::cbor::Value::Map(entries) = &mut value {
        entries.retain(|(k, _)| !matches!(k.as_text(), Some("runtime_version" | "crit")));
    }
    let tags: Vec<_> = runtime::check_negotiation(&value)
        .iter()
        .filter_map(|i| i.rule())
        .collect();
    assert_eq!(tags, ["RT1", "RT1"]);
}

#[test]
fn every_rule_violation_is_rejected_with_its_tag() {
    let cases: Vec<(&str, String)> = vec![
        // RT2: the two shapes are exclusive.
        (
            "RT2",
            broken("  containers:", "  image: \"x@sha256:0\"\n  containers:"),
        ),
        ("RT2", broken("instancing: per_team", "instancing: nope")),
        // RT3: container names.
        ("RT3", broken("name: web", "name: Web_1")),
        ("RT3", broken("name: db\n", "name: web\n")),
        // RT4 = P1/P2: every container image is digest-pinned.
        (
            "P1",
            broken(&format!("ghcr.io/ctf/db@{DIGEST}"), "ghcr.io/ctf/db"),
        ),
        (
            "P2",
            broken(
                &format!("ghcr.io/ctf/db@{DIGEST}"),
                &format!("ghcr.io/ctf/db:1@{DIGEST}"),
            ),
        ),
        // RT5: env.
        ("RT5", broken("MODE: prod", "CTF_SEED: abc")),
        ("RT5", broken("MODE: prod", "\"BAD-NAME\": x")),
        // RT6: ports.
        (
            "RT6",
            broken(
                "{ container: 5432, protocol: tcp }",
                "{ container: 0, protocol: tcp }",
            ),
        ),
        (
            "RT6",
            broken(
                "{ container: 5432, protocol: tcp }",
                "{ container: 5432, protocol: sctp }",
            ),
        ),
        // RT7: readiness.
        (
            "RT7",
            broken(
                "{ exec: { command: [pg_isready] } }",
                "{ tcp: 5432, exec: { command: [x] } }",
            ),
        ),
        (
            "RT7",
            broken("{ exec: { command: [pg_isready] } }", "{ timeout: 5s }"),
        ),
        ("RT7", broken("path: /healthz", "path: healthz")),
        (
            "RT7",
            broken(
                "{ exec: { command: [pg_isready] } }",
                "{ exec: { command: [] } }",
            ),
        ),
        // RT8: resources.
        ("RT8", broken("pids: 64", "pids: 0")),
        ("RT8", broken("cpu_limit: 500m", "cpu_limit: \"\"")),
        // RT10: routes.
        (
            "RT10",
            broken(
                "target_port: 8080, primary: true",
                "target_port: 9999, primary: true",
            ),
        ),
        ("RT10", broken("primary: true", "primary: false")),
        ("RT10", broken("name: admin_panel", "name: app")),
        ("RT10", broken("name: admin_panel", "name: Admin-Panel")),
        // RT11: empty-dir mounts.
        ("RT11", broken("size_limit: 64Mi", "size_limit: \"\"")),
        (
            "RT11",
            broken(
                "{ container: web, mount_path: /tmp }",
                "{ container: nope, mount_path: /tmp }",
            ),
        ),
        // RT12: the pvc.
        (
            "RT12",
            broken(
                "    container: db\n    mount_path: /var/lib/data",
                "    container: ghost\n    mount_path: /var/lib/data",
            ),
        ),
        // RT13: mount paths.
        ("RT13", broken("mount_path: /tmp", "mount_path: tmp")),
        ("RT13", broken("mount_path: /tmp", "mount_path: /a/../b")),
        ("RT13", broken("mount_path: /tmp", "mount_path: /ctf/flag")),
        (
            "RT13",
            broken("mount_path: /tmp", "mount_path: /ctf/seed/x"),
        ),
        (
            "RT13",
            broken("mount_path: /var/lib/data", "mount_path: /var/tmp"),
        ),
    ];
    for (rule, yaml) in cases {
        let got = rules(&yaml);
        assert!(
            got.contains(&rule),
            "expected {rule} for:\n{yaml}\ngot {got:?}"
        );
    }
}

#[test]
fn a_list_runtime_with_no_primary_route_or_no_routes_is_rt10() {
    let no_routes = {
        let yaml = list_yaml();
        let cut = yaml.find("  routes:").unwrap();
        let end = yaml.find("  empty_dir_mounts:").unwrap();
        format!("{}{}", &yaml[..cut], &yaml[end..])
    };
    assert!(rules(&no_routes).contains(&"RT10"));
}

#[test]
fn list_keys_without_containers_are_rt2() {
    let yaml = format!(
        "{}  routes:\n    - {{ name: app, target_port: 1337, primary: true }}\n",
        single_yaml()
    );
    assert!(rules(&yaml).contains(&"RT2"));
}

#[test]
fn an_unknown_runtime_key_is_still_rejected_at_authoring() {
    let yaml = broken("inject_seed: true", "inject_sead: true");
    assert!(ChallengeDoc::from_yaml(&yaml).is_err());
}

#[test]
fn display_is_validated_and_inline_output_is_bounded() {
    let base = "spec: 1\nid: gen\nname: G\nflag: derived\ngenerate:\n  wasm: gen.wasm\n  determinism: strict\n  outputs:\n";
    let hidden = format!("{base}    - {{ name: o, player_visible: false, display: inline }}\n");
    assert!(rules(&hidden).contains(&"OD2"));
    let bad = format!("{base}    - {{ name: o, player_visible: true, display: popup }}\n");
    assert!(rules(&bad).contains(&"OD1"));
    let ok = format!("{base}    - {{ name: o, player_visible: true, display: inline }}\n");
    assert!(rules(&ok).is_empty());

    assert!(runtime::check_inline_output("o", &[b'a'; 4096]).is_none());
    assert_eq!(
        runtime::check_inline_output("o", &[b'a'; 4097])
            .unwrap()
            .rule(),
        Some("OD3")
    );
    assert_eq!(
        runtime::check_inline_output("o", &[0xff, 0xfe])
            .unwrap()
            .rule(),
        Some("OD3")
    );
}

#[test]
fn only_opted_in_containers_inject() {
    let doc = ChallengeDoc::from_yaml(&list_yaml()).unwrap();
    let descriptor = pack::descriptor_for(&doc).unwrap();
    let seeded: Vec<&str> = descriptor
        .containers
        .iter()
        .filter(|c| c.inject_seed)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(seeded, ["web"]);
    assert!(descriptor.containers.iter().all(|c| !c.inject_flag));
}

/// A hostile pod must not buy quadratic comparisons from the policy pass: the
/// duplicate-name, route and mount checks use sets (review of PR 135).
#[test]
fn a_pod_of_tens_of_thousands_of_containers_is_checked_in_linear_time() {
    use ctf_format::cbor::Value;
    let text = |s: &str| Value::Text(s.to_owned());
    let image = format!("ghcr.io/ctf/web@{DIGEST}");
    let containers: Vec<Value> = (0..50_000)
        .map(|i| {
            Value::Map(vec![
                (text("name"), Value::Text(format!("c{i}"))),
                (text("image"), Value::Text(image.clone())),
            ])
        })
        .collect();
    let runtime = Value::Map(vec![
        (text("instancing"), text("shared")),
        (text("ttl"), text("30m")),
        (text("containers"), Value::Array(containers)),
        (text("routes"), Value::Array(vec![])),
    ]);
    let started = std::time::Instant::now();
    let issues = runtime::check_runtime(&runtime);
    assert!(issues.iter().any(|i| i.rule() == Some("RT10")));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the runtime check is not linear: {:?}",
        started.elapsed()
    );
}
