//! The authoring surface: YAML in, a schema-checked document out.
//!
//! Normative: `spec/SPEC.md` §7.6 for the manifest keys these declarations
//! compile to, and design §10 for the authoring surface itself.
//!
//! # Why this rejects unknown keys, when the manifest does not
//!
//! The manifest's `crit` mechanism (spec §7.3) is *reader* forward
//! compatibility: an unknown key not named in `crit` is carried and ignored, which
//! is what lets the schema grow without breaking older readers. That is the right
//! behaviour for a reader and the wrong one for an author. A misspelled optional
//! key — `visibilty` for `visibility`, say — is carried, the value the author meant
//! to set is absent, and nothing at the container layer notices: exactly the
//! "silently publish a hidden challenge mid-event" incident design §10 names.
//!
//! The two mechanisms answer different questions, and this one answers "did the
//! author spell that right?". Every structure below therefore carries
//! `deny_unknown_fields`, so an unknown or misspelled key is a hard error at
//! authoring time, before a single byte is packed.
//!
//! # Errors name the key
//!
//! Authoring YAML is the author's own input, not a hostile byte stream, so unlike
//! the container's errors ([`crate::Error`]) these *do* echo the offending key.
//! Naming it is the whole point of the ticket; an error that said only "invalid
//! field" would leave the author hunting.

use core::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use crate::cbor::Value;
use crate::manifest::{MAX_MIRROR_LEN, check_id, check_name, check_path};

/// The highest authoring `spec` this build understands.
///
/// Independent of the container's `version_major.minor` and of
/// [`crate::manifest::MANIFEST_SPEC`], for the reasons spec §7.2 gives: the YAML
/// schema is its own thing.
pub const AUTHORING_SPEC: u64 = 1;

/// A parse or schema error from the authoring surface.
///
/// Carries the underlying diagnostic verbatim, which names the offending key
/// (serde's unknown-field message is "unknown field `…`"). See the module docs for
/// why echoing author input is correct here and not in [`crate::Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoringError {
    message: String,
}

impl AuthoringError {
    fn from_message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The diagnostic an author should read.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for AuthoringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for AuthoringError {}

/// A whole authoring document, as the YAML front end sees it.
///
/// Field names and nesting mirror design §10's example exactly. Unknown keys are
/// rejected at every level.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeDoc {
    /// Authoring schema version. Must be [`AUTHORING_SPEC`] or lower.
    pub spec: u64,
    /// Challenge identifier; the same shape the manifest enforces (spec §7.2).
    pub id: String,
    /// Challenge version. Absent means `0`.
    #[serde(default)]
    pub version: u64,
    /// Human-readable title.
    pub name: String,
    /// Challenge category.
    #[serde(default)]
    pub category: Option<String>,
    /// Markdown description.
    #[serde(default)]
    pub description: Option<String>,
    /// How the flag is derived. `flag: derived` is the one-word form.
    #[serde(default)]
    pub flag: Option<FlagSpec>,
    /// Generator declaration.
    #[serde(default)]
    pub generate: Option<GenerateSpec>,
    /// Runtime declaration.
    #[serde(default)]
    pub runtime: Option<RuntimeSpec>,
    /// Sealed-release declaration.
    #[serde(default)]
    pub sealed: Option<SealedSpec>,
    /// Solvability-gate declaration.
    #[serde(default)]
    pub verify: Option<VerifySpec>,
    /// Platform overlay: fields the format does not own (spec §7.7).
    #[serde(default)]
    pub platform: Option<PlatformSpec>,
    /// Static payloads carried inline in the bundle, in section order.
    ///
    /// An entry is a section: it becomes a `names` entry and, when it declares a
    /// `path`, a `paths` entry (spec §7.2). This is the authoring surface for a
    /// directory tree such as `src/main.c`; generated outputs remain declarations
    /// of a later pass.
    #[serde(default)]
    pub artifacts: Vec<ArtifactSpec>,
    /// Payloads too large to carry inline, declared by mirror metadata.
    ///
    /// Design §10's last block: a forensics image is committed to by its BLAKE3
    /// root and length, while its bytes live behind one or more mirrors (spec
    /// §5.7, §7.4). No `path` is possible here — the payload is never extracted
    /// from the bundle because it is never in it.
    #[serde(default, deserialize_with = "deserialize_external_list")]
    pub external: Vec<ExternalSpec>,
}

impl ChallengeDoc {
    /// Parse and strictly schema-check an authoring document.
    ///
    /// Unknown and misspelled keys are rejected at every nesting level, and the
    /// error names the key.
    pub fn from_yaml(yaml: &str) -> Result<Self, AuthoringError> {
        let doc: Self = serde_yaml_ng::from_str(yaml)
            .map_err(|e| AuthoringError::from_message(e.to_string()))?;
        if doc.spec > AUTHORING_SPEC {
            return Err(AuthoringError::from_message(format!(
                "authoring `spec` {} is newer than this build implements ({AUTHORING_SPEC})",
                doc.spec
            )));
        }
        Ok(doc)
    }

    /// The manifest keys this document declares, in no particular order.
    ///
    /// These are the later-phase keys of spec §7.6 — `flag`, `generate`,
    /// `runtime`, `sealed`, `verify` — plus `version`, `category`, and
    /// `description`. Each is emitted only when the author gave it, so an author
    /// who writes the minimal manifest-only challenge produces none.
    ///
    /// Cross-references this function cannot resolve — a section `name_id` for an
    /// external payload, the `names` table a generator's output names index — are
    /// `ctf pack`'s job (design §10, ticket 35), not the schema's.
    pub fn manifest_entries(&self) -> Vec<(Value, Value)> {
        let mut out = Vec::new();
        if self.version != 0 {
            out.push((text("version"), Value::Uint(self.version)));
        }
        if let Some(c) = &self.category {
            out.push((text("category"), Value::Text(c.clone())));
        }
        if let Some(d) = &self.description {
            out.push((text("description"), Value::Text(d.clone())));
        }
        if let Some(f) = &self.flag {
            out.push((text("flag"), f.to_cbor()));
        }
        if let Some(g) = &self.generate {
            out.push((text("generate"), g.to_cbor()));
        }
        if let Some(r) = &self.runtime {
            out.push((text("runtime"), r.to_cbor()));
            if r.uses_container_list() {
                // RT1: the negotiation key. `ctf pack` lists it in `crit` (§7.3).
                out.push((
                    text(crate::runtime::RUNTIME_VERSION_KEY),
                    Value::Uint(crate::runtime::RUNTIME_VERSION),
                ));
            }
        }
        if let Some(s) = &self.sealed {
            out.push((text("sealed"), s.to_cbor()));
        }
        if let Some(v) = &self.verify {
            out.push((text("verify"), v.to_cbor()));
        }
        if let Some(p) = &self.platform {
            out.push((text("platform"), p.to_cbor()));
        }
        out
    }

    /// The platform overlay namespace this document targets.
    ///
    /// The author may name their own namespace (spec §7.7); absent, the reference
    /// platform's namespace is used, which is what `ctf pack`'s descriptor reads.
    pub fn platform_namespace(&self) -> &str {
        self.platform
            .as_ref()
            .and_then(|p| p.namespace.as_deref())
            .unwrap_or(crate::descriptor::DEFAULT_PLATFORM_NAMESPACE)
    }
}

/// One finding from [`ChallengeDoc::validate`].
///
/// `key` is the dotted path of the offending key — `generate.determinism`,
/// `runtime.ports[0].protocol`, `sealed.members` — so an author knows exactly what to
/// fix. Authoring input is the author's own file, not a hostile byte stream, so this
/// names the key rather than restating the rule abstractly (spec §7.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    key: String,
    message: String,
    severity: Severity,
    rule: Option<&'static str>,
}

/// Whether an issue blocks packing or is advice.
///
/// A misspelled key, a missing required value, or a digest-less image is an
/// [`Severity::Error`]: packing would produce a bundle the platform rejects or, worse,
/// one it accepts wrongly. A third-party origin in a description is a
/// [`Severity::Warning`]: it is a real risk, but it is the author's call and a
/// challenge with a legitimate hyperlink must still pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Packing must fail until the issue is fixed.
    Error,
    /// Packing proceeds; the issue is reported.
    Warning,
}

impl ValidationIssue {
    /// Build an error issue for `key`. `pub(crate)` so the packer can report a
    /// synthesized name that violates the manifest's shape rules under the
    /// authoring key it came from (spec §7.8).
    pub(crate) fn new(key: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            message: message.into(),
            severity: Severity::Error,
            rule: None,
        }
    }

    /// Build an error issue for `key` that names the spec rule it violates.
    pub(crate) fn tagged(
        rule: &'static str,
        key: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            message: message.into(),
            severity: Severity::Error,
            rule: Some(rule),
        }
    }

    /// The spec rule tag (`RT3`, `OD2`, …), when the finding has one.
    pub fn rule(&self) -> Option<&'static str> {
        self.rule
    }

    /// Build a warning issue for `key`.
    pub(crate) fn warning(key: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            message: message.into(),
            severity: Severity::Warning,
            rule: None,
        }
    }

    /// The dotted path of the offending key.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// What is wrong with it.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Whether this issue blocks packing.
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// Whether this issue blocks packing.
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.rule {
            Some(rule) => write!(f, "[{rule}] `{}`: {}", self.key, self.message),
            None => write!(f, "`{}`: {}", self.key, self.message),
        }
    }
}

impl core::error::Error for ValidationIssue {}

/// One value from a fixed set, reported under its key when it is not one of them.
fn one_of(issues: &mut Vec<ValidationIssue>, key: &str, value: &str, allowed: &[&str]) {
    if !allowed.contains(&value) {
        issues.push(ValidationIssue::new(
            key,
            format!("must be one of {}", allowed.join(", ")),
        ));
    }
}

fn non_empty(issues: &mut Vec<ValidationIssue>, key: &str, value: &str) {
    if value.is_empty() {
        issues.push(ValidationIssue::new(key, "must not be empty"));
    }
}

/// `event_end`, `manual`, or `stage:<id>` with a non-empty id (spec §7.6).
fn valid_release(release: &str) -> bool {
    matches!(release, "event_end" | "manual")
        || release
            .strip_prefix("stage:")
            .is_some_and(|id| !id.is_empty())
}

impl ChallengeDoc {
    /// Check the values the typed schema cannot express, plus the policy rules that
    /// span keys.
    ///
    /// The schema itself (unknown keys, required keys, value types) is enforced by
    /// [`ChallengeDoc::from_yaml`] before this runs. What is left is *semantics*: an
    /// enum whose value is not one of its allowed names, an `id` or output name that
    /// violates the manifest's shape rules, and the serving policy that a section may
    /// not be both sealed and player-visible (spec §5.3, R5).
    ///
    /// An empty return means the document is valid and `ctf pack` will not be
    /// surprised by it.
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();

        if check_id(&self.id).is_err() {
            issues.push(ValidationIssue::new(
                "id",
                "must be 1-64 bytes of lowercase ASCII letters, digits, and hyphens, \
                 and must not begin or end with a hyphen",
            ));
        }

        match &self.flag {
            Some(FlagSpec::Shorthand(s)) => non_empty(&mut issues, "flag", s),
            Some(FlagSpec::Detailed(d)) => {
                non_empty(&mut issues, "flag.derive", &d.derive);
                if let Some(scope) = &d.scope {
                    one_of(
                        &mut issues,
                        "flag.scope",
                        scope,
                        &["player", "team", "event"],
                    );
                }
            }
            None => {}
        }

        // DF5. A stage key derives from the previous stage's flag (spec §22.4), so
        // the gate is exactly as strong as that flag's entropy. An 80-bit derived
        // flag is an acceptable key; a guessable static string is not. The check
        // lives here, at the authoring boundary, so the author is told before a byte
        // is packed rather than at the point a player can already read stage 1.
        if self
            .flag
            .as_ref()
            .is_some_and(|spec| stage_gate_declared(spec) && !flag_is_derived(spec))
        {
            issues.push(ValidationIssue::new(
                "flag.stage_gate",
                "a stage gate needs a derived flag: a stage key derives from the previous \
                 stage's flag (spec §22.4), so a static, guessable string is not a key \
                 (spec §22.5, DF5). Use `derive: hkdf-sha256`, or `flag: derived`",
            ));
        }

        if let Some(g) = &self.generate {
            one_of(
                &mut issues,
                "generate.determinism",
                &g.determinism,
                &["strict", "flag_only", "none"],
            );

            // The determinism mode fixes whether a generator exists at all (spec
            // §7.6, §23.7). `flag_only` requires no generator; every other mode
            // requires one, because a mode that promises reproducibility without a
            // module to reproduce is a claim the bundle cannot back.
            if g.determinism == "flag_only" {
                if g.wasm.is_some() {
                    issues.push(ValidationIssue::new(
                        "generate.wasm",
                        "`flag_only` needs no generator; remove `wasm` or use \
                         `determinism: strict`",
                    ));
                }
                if !g.outputs.is_empty() {
                    issues.push(ValidationIssue::new(
                        "generate.outputs",
                        "`flag_only` produces no outputs; remove `outputs` or use \
                         `determinism: strict`",
                    ));
                }
            } else {
                match &g.wasm {
                    None => issues.push(ValidationIssue::new(
                        "generate.wasm",
                        "a generator is required unless `determinism: flag_only`",
                    )),
                    Some(wasm) => non_empty(&mut issues, "generate.wasm", wasm),
                }
            }

            let mut seen: Vec<&str> = Vec::new();
            for (i, output) in g.outputs.iter().enumerate() {
                let key = format!("generate.outputs[{i}].name");
                if let Some(reason) = check_name(&output.name) {
                    issues.push(ValidationIssue::new(key.clone(), reason));
                }
                if seen.contains(&output.name.as_str()) {
                    issues.push(ValidationIssue::new(key, "duplicate output name"));
                }
                seen.push(&output.name);
                if let Some(display) = &output.display {
                    if !matches!(display.as_str(), "inline" | "download") {
                        issues.push(ValidationIssue::tagged(
                            "OD1",
                            format!("generate.outputs[{i}].display"),
                            "must be `inline` or `download`",
                        ));
                    }
                    if !output.player_visible {
                        issues.push(ValidationIssue::tagged(
                            "OD2",
                            format!("generate.outputs[{i}].display"),
                            "requires a player-visible output",
                        ));
                    }
                }
            }

            // The interface and profile are versions, and 0 is not one (spec
            // §23.5). A higher version is *not* rejected here: a newer interface is
            // a forward-compatibility question the host answers by refusing to run
            // it (G6/G7), and the authoring tool must not decide it for the reader.
            for (key, value) in [
                ("generate.interface", g.interface),
                ("generate.profile", g.profile),
            ] {
                if value == Some(0) {
                    issues.push(ValidationIssue::new(key, "must be at least 1"));
                }
            }
        }

        if let Some(r) = &self.runtime {
            // The container-list shape reports these two as RT2 below; the shorthand
            // keeps its untagged 0.3 messages.
            if !r.uses_container_list() {
                one_of(
                    &mut issues,
                    "runtime.instancing",
                    &r.instancing,
                    &["shared", "per_team"],
                );
                non_empty(&mut issues, "runtime.ttl", &r.ttl);
            }
            if let Some(image) = &r.image {
                non_empty(&mut issues, "runtime.image", image);
                // Ticket 61: the image is a digest, never a tag. Checked here at
                // authoring time, and again by the policy pass an ingest pipeline
                // runs, so the two cannot drift.
                if !image.is_empty()
                    && let Err(e) = crate::policy::check_image_ref(image)
                {
                    issues.push(ValidationIssue::new("runtime.image", e.to_string()));
                }
            }
            if let Some(res) = &r.resources {
                non_empty(&mut issues, "runtime.resources.cpu", &res.cpu);
                non_empty(&mut issues, "runtime.resources.memory", &res.memory);
            }
            if let Some(readiness) = &r.readiness {
                non_empty(&mut issues, "runtime.readiness.timeout", &readiness.timeout);
            }
            for (i, port) in r.ports.iter().flatten().enumerate() {
                one_of(
                    &mut issues,
                    &format!("runtime.ports[{i}].protocol"),
                    &port.protocol,
                    &["tcp", "udp"],
                );
            }
            // The two shapes are exclusive, and the list shape has its own rules
            // (spec §7.6, RT2–RT13). They run over the same CBOR the manifest will
            // carry, through the function the read-time pass uses, so an author sees
            // at pack time exactly what an ingest would say.
            let cbor = r.to_cbor();
            for issue in crate::runtime::check_runtime(&cbor) {
                issues.push(ValidationIssue::tagged(
                    issue.rule().unwrap_or("RT2"),
                    issue.key(),
                    issue.message(),
                ));
            }
            if !r.uses_container_list() {
                // The 0.3 shorthand has no serde-required keys any more, so the
                // keys it still needs are named here.
                for (key, present) in [
                    ("runtime.image", r.image.is_some()),
                    ("runtime.ports", r.ports.is_some()),
                    ("runtime.resources", r.resources.is_some()),
                    ("runtime.readiness", r.readiness.is_some()),
                ] {
                    if !present {
                        issues.push(ValidationIssue::tagged(
                            "RT2",
                            key,
                            "is required unless `containers` is declared",
                        ));
                    }
                }
            }
        }

        if let Some(s) = &self.sealed {
            if !valid_release(&s.release) {
                issues.push(ValidationIssue::new(
                    "sealed.release",
                    "must be `event_end`, `manual`, or `stage:<id>`",
                ));
            }
            // The serving policy, enforced here so an author sees it before packing
            // and again in the container (R5). A member cannot be sealed and
            // player-visible at once: it is either withheld until release or served,
            // never both.
            if let Some(g) = &self.generate {
                for member in &s.members {
                    if g.outputs
                        .iter()
                        .any(|o| &o.name == member && o.player_visible)
                    {
                        issues.push(ValidationIssue::new(
                            "sealed.members",
                            format!(
                                "`{member}` is both sealed and player-visible \
                                 (spec §5.3, R5)"
                            ),
                        ));
                    }
                }
            }
            // An inline artifact is player-visible by construction, so sealing one
            // is the same R5 conflict. Checked here rather than left to the serving
            // pass, which would discover it only after ingest.
            for member in &s.members {
                if self.artifacts.iter().any(|a| &a.name == member) {
                    issues.push(ValidationIssue::new(
                        "sealed.members",
                        format!(
                            "`{member}` is an inline artifact and is player-visible \
                             (spec §5.3, R5)"
                        ),
                    ));
                }
            }
        }

        if let Some(v) = &self.verify {
            non_empty(&mut issues, "verify.solver", &v.solver);
            non_empty(&mut issues, "verify.expect", &v.expect);
            if let Some(live) = &v.live {
                non_empty(&mut issues, "verify.live.interval", &live.interval);
            }
        }

        // Ticket 68. A description that references an absolute third-party URL can
        // leak the capability URL in the Referer header of a challenge frontend. The
        // format cannot rewrite a frontend, so the policy warns here and the packer
        // records a `no-referrer` default in the descriptor. A challenge that vendors
        // its assets references them relatively and produces no warning.
        if let Some(d) = &self.description {
            for origin in crate::policy::third_party_origins(d) {
                issues.push(ValidationIssue::warning(
                    "description",
                    format!(
                        "references the third-party origin `{origin}`; vendor the asset or use a \
                         relative reference so the capability URL cannot leak in a Referer header"
                    ),
                ));
            }
        }

        if let Some(p) = &self.platform {
            if let Some(ns) = &p.namespace {
                non_empty(&mut issues, "platform.namespace", ns);
            }
            if let Some(level) = p.level
                && level < 0
            {
                issues.push(ValidationIssue::new(
                    "platform.level",
                    "must not be negative",
                ));
            }
        }

        issues.extend(self.artifact_issues());
        issues.extend(self.external_issues());

        issues
    }

    /// The rules that apply to `artifacts` entries, shared by [`ChallengeDoc::validate`]
    /// and `ctf pack`'s manifest builder.
    ///
    /// The path shape is checked with [`check_path`], the same component-by-component
    /// rule the manifest decoder applies (M23), so the authoring surface cannot accept
    /// a path the format rejects. What the manifest cannot check is a *destination*
    /// collision with a section that has no `paths` entry — that section keeps its
    /// flat name (§7.2) — so the effective destination is compared here as well. That
    /// is M24's invariant, not merely its literal map comparison: two sections must
    /// not extract to one file.
    ///
    /// `pub(crate)` because `pack` runs it when a caller builds a manifest without
    /// going through [`ChallengeDoc::errors`] first, so both paths reject the same
    /// document.
    pub(crate) fn artifact_issues(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        let mut seen_names: Vec<&str> = Vec::new();
        // Effective destinations already claimed by a section: the manifest's flat
        // name and every generator output's flat name (a generator output becomes a
        // section at run time, §7.6). `sealed.members` and `verify.solver` *name* a
        // section — the same section may be both — so they declare no second
        // destination and are not seeds here.
        let mut destinations: Vec<(String, String)> = Vec::new();
        claim(
            &mut destinations,
            &mut issues,
            "manifest",
            "the manifest section (§7.1)".to_owned(),
        );
        if let Some(g) = &self.generate {
            for (i, output) in g.outputs.iter().enumerate() {
                claim(
                    &mut destinations,
                    &mut issues,
                    &output.name,
                    format!("generate.outputs[{i}].name"),
                );
            }
        }

        for (i, artifact) in self.artifacts.iter().enumerate() {
            if let Some(reason) = check_name(&artifact.name) {
                issues.push(ValidationIssue::new(format!("artifacts[{i}].name"), reason));
            }
            // `manifest` is `name_id` 0 and `pack` emits that section itself. A second
            // section with the same name would be assigned the same identity, which
            // the section table rejects far from the author's file.
            let reserved = artifact.name == "manifest";
            if reserved {
                issues.push(ValidationIssue::new(
                    format!("artifacts[{i}].name"),
                    "`manifest` is reserved for the manifest section",
                ));
            }
            if seen_names.contains(&artifact.name.as_str()) {
                issues.push(ValidationIssue::new(
                    format!("artifacts[{i}].name"),
                    "duplicate artifact name",
                ));
            }
            seen_names.push(&artifact.name);

            if artifact.source.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("artifacts[{i}].source"),
                    "must not be empty",
                ));
            }

            if let Some(path) = &artifact.path
                && let Some(reason) = check_path(path)
            {
                issues.push(ValidationIssue::new(
                    format!("artifacts[{i}].path"),
                    format!(
                        "{reason}; a destination is a relative POSIX path whose every \
                         component is a name (no `.`, `..`, leading `/`, or `\\`)"
                    ),
                ));
            }

            let destination = artifact.path.as_deref().unwrap_or(&artifact.name);
            if !reserved {
                let key = if artifact.path.is_some() {
                    format!("artifacts[{i}].path")
                } else {
                    format!("artifacts[{i}].name")
                };
                claim(&mut destinations, &mut issues, destination, key);
            }
        }

        issues
    }

    /// The rules that apply to `external` entries.
    ///
    /// A root's shape is checked where it is parsed — the `external[i].root`
    /// diagnostic comes from the field deserializer — because the stored type is
    /// `[u8; 32]` and no other length can exist by the time this runs. What is left
    /// is the cross-entry and cross-key work: the name is a section identity (spec
    /// §5.1) and a mirror list is the only way to fetch the payload (spec §7.4), so
    /// both are checked here before a byte is packed.
    pub(crate) fn external_issues(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if self.external.is_empty() {
            return issues;
        }
        // Every other name the document assigns. `sealed.members` and
        // `verify.solver` *name* a section rather than declaring one, and the same
        // section may be both; an external entry is a section too, so a shared name
        // would give one identity two payload sources, which the format cannot
        // represent (spec §7.4, M20).
        let mut assigned: Vec<(&str, &str)> = Vec::new();
        if let Some(g) = &self.generate {
            if let Some(wasm) = &g.wasm {
                assigned.push((wasm, "generate.wasm"));
            }
            for output in &g.outputs {
                assigned.push((&output.name, "generate.outputs"));
            }
        }
        if let Some(s) = &self.sealed {
            for member in &s.members {
                assigned.push((member, "sealed.members"));
            }
        }
        if let Some(v) = &self.verify {
            assigned.push((&v.solver, "verify.solver"));
        }

        let mut seen: Vec<&str> = Vec::new();
        for (i, external) in self.external.iter().enumerate() {
            let name_key = format!("external[{i}].name");
            if let Some(reason) = check_name(&external.name) {
                issues.push(ValidationIssue::new(name_key.clone(), reason));
            }
            if external.name == "manifest" {
                issues.push(ValidationIssue::new(
                    name_key.clone(),
                    "`manifest` is reserved for the manifest section",
                ));
            }
            if seen.contains(&external.name.as_str()) {
                issues.push(ValidationIssue::new(
                    name_key.clone(),
                    "duplicate external name",
                ));
            }
            seen.push(&external.name);

            // Inline and external are two payload sources for one identity, so one
            // entry cannot be both (design §5's archetype table).
            if self.artifacts.iter().any(|a| a.name == external.name) {
                issues.push(ValidationIssue::new(
                    name_key.clone(),
                    "is also an `artifacts` entry; a payload cannot be both inline and external",
                ));
            } else if let Some((_, key)) = assigned.iter().find(|(n, _)| *n == external.name) {
                issues.push(ValidationIssue::new(
                    name_key.clone(),
                    format!("already names a section through `{key}`"),
                ));
            }

            if external.mirrors.is_empty() {
                issues.push(ValidationIssue::new(
                    format!("external[{i}].mirrors"),
                    "must not be empty; a payload with no mirror cannot be fetched",
                ));
            }
            for (j, mirror) in external.mirrors.iter().enumerate() {
                if mirror.is_empty() || mirror.len() > MAX_MIRROR_LEN {
                    issues.push(ValidationIssue::new(
                        format!("external[{i}].mirrors[{j}]"),
                        "must be 1 to 2048 bytes (spec §7.4, M18)",
                    ));
                }
            }
        }

        issues
    }

    /// The blocking issues only. [`ChallengeDoc::validate`] returns warnings too.
    pub fn errors(&self) -> Vec<ValidationIssue> {
        self.validate()
            .into_iter()
            .filter(|i| i.is_error())
            .collect()
    }

    /// The non-blocking issues only — advice, not a reason to refuse packing.
    pub fn warnings(&self) -> Vec<ValidationIssue> {
        self.validate()
            .into_iter()
            .filter(|i| !i.is_error())
            .collect()
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Claim a section's effective destination, or report that another key claimed it
/// first. §7.8 compares the manifest, every artifact, and every generated output;
/// a sealed member or the solver *names* a section and declares no destination, so
/// the same rule applies to a seed and to an artifact's declared `path`.
fn claim(
    destinations: &mut Vec<(String, String)>,
    issues: &mut Vec<ValidationIssue>,
    destination: &str,
    key: String,
) {
    if destination.is_empty() {
        return;
    }
    if let Some((_, other)) = destinations.iter().find(|(d, _)| d == destination) {
        issues.push(ValidationIssue::new(
            key,
            format!("destination collides with {other}"),
        ));
        return;
    }
    destinations.push((destination.to_owned(), key));
}

/// Entries are emitted in whatever order the author wrote them; the canonical
/// encoder sorts and rejects duplicates, so this needs no ordering discipline.
fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

/// How a section's flag is derived.
///
/// `flag: derived` is the shorthand the design document leads with; the expanded
/// form names the derivation explicitly for a challenge that needs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlagSpec {
    /// The one-word form: `flag: derived`.
    Shorthand(String),
    /// The expanded form.
    Detailed(FlagDetail),
}

impl FlagSpec {
    fn to_cbor(&self) -> Value {
        match self {
            Self::Shorthand(s) => Value::Text(s.clone()),
            Self::Detailed(d) => {
                let mut entries = vec![("derive", text(&d.derive))];
                if let Some(t) = &d.template {
                    entries.push(("template", Value::Text(t.clone())));
                }
                if let Some(s) = &d.scope {
                    entries.push(("scope", Value::Text(s.clone())));
                }
                if d.stage_gate {
                    entries.push(("stage_gate", Value::Bool(true)));
                }
                map(entries)
            }
        }
    }
}

/// Whether a flag has entropy from `event_secret` (a *derived* flag), as opposed to
/// a literal string a player could guess (*static*).
///
/// Stage gating builds its key from the previous stage's flag (spec §22.4), so the
/// gate is exactly as strong as the flag's entropy: an 80-bit derived flag is an
/// acceptable key, a guessable static string is not (spec §22.5, DF5). The
/// derivations this build implements are `derived` and `hkdf-sha256`; `static` and
/// `none` name a literal. Any other value is treated as static, because an unknown
/// derivation cannot be assumed to contribute entropy.
fn flag_is_derived(spec: &FlagSpec) -> bool {
    match spec {
        FlagSpec::Shorthand(s) => is_derivation(s),
        FlagSpec::Detailed(d) => is_derivation(&d.derive),
    }
}

fn is_derivation(name: &str) -> bool {
    matches!(name, "derived" | "hkdf-sha256")
}

/// Whether the document declares a stage gate at all.
fn stage_gate_declared(spec: &FlagSpec) -> bool {
    matches!(spec, FlagSpec::Detailed(d) if d.stage_gate)
}

/// The expanded `flag:` mapping.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagDetail {
    /// Derivation function, e.g. `hkdf-sha256`.
    pub derive: String,
    /// Flag template, e.g. `ctf{rop_%s}`.
    #[serde(default)]
    pub template: Option<String>,
    /// `player`, `team`, or `event`.
    #[serde(default)]
    pub scope: Option<String>,
    /// Whether a later stage's key derives from this flag. Requires a *derived* flag
    /// (spec §22.5, DF5): a static string is not a key.
    #[serde(default)]
    pub stage_gate: bool,
}

/// A hand-written deserializer so `flag:` accepts a scalar or a map without the
/// anonymous "did not match any variant" error an untagged enum would produce.
/// A misspelling inside the map still names the key, which is the whole point.
impl<'de> Deserialize<'de> for FlagSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FlagVisitor;

        impl<'de> Visitor<'de> for FlagVisitor {
            type Value = FlagSpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`derived`, another derivation name, or a `flag:` mapping")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(FlagSpec::Shorthand(v.to_owned()))
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                use serde::de::value::MapAccessDeserializer;
                let detail = FlagDetail::deserialize(MapAccessDeserializer::new(map))?;
                Ok(FlagSpec::Detailed(detail))
            }
        }

        deserializer.deserialize_any(FlagVisitor)
    }
}

/// `generate:` — how the deterministic generator is declared.
///
/// `wasm` and `outputs` are optional at the schema level because the
/// `flag_only` determinism mode has no generator at all (spec §7.6, §23.7);
/// [`ChallengeDoc::validate`] enforces the pairing the mode requires, naming the
/// key that is wrong rather than making the shape unrepresentable and forcing the
/// error into serde's anonymous "missing field".
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateSpec {
    /// Generator module, by name. Required unless `determinism: flag_only`.
    #[serde(default)]
    pub wasm: Option<String>,
    /// `strict`, `flag_only`, or `none`.
    pub determinism: String,
    /// Named outputs the generator produces. Absent when `flag_only`.
    #[serde(default)]
    pub outputs: Vec<OutputSpec>,
    /// Generator interface version (spec §23.5). Absent means 1.
    #[serde(default)]
    pub interface: Option<u64>,
    /// WASM feature profile (spec §23.5). Absent means 1.
    #[serde(default)]
    pub profile: Option<u64>,
}

impl GenerateSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![("determinism", text(&self.determinism))];
        if let Some(wasm) = &self.wasm {
            entries.push(("wasm", text(wasm)));
        }
        // A `flag_only` generator carries neither `wasm` nor `outputs` (spec
        // §7.6); every other mode carries both, even when the output list is empty.
        if self.determinism != "flag_only" {
            entries.push((
                "outputs",
                Value::Array(self.outputs.iter().map(OutputSpec::to_cbor).collect()),
            ));
        }
        if let Some(interface) = self.interface {
            entries.push(("interface", Value::Uint(interface)));
        }
        if let Some(profile) = self.profile {
            entries.push(("profile", Value::Uint(profile)));
        }
        map(entries)
    }
}

/// One `generate.outputs` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Output name; indexes the manifest's name table.
    pub name: String,
    /// Whether the output may be served to a player.
    pub player_visible: bool,
    /// Optional presentation for player-visible output.
    #[serde(default)]
    pub display: Option<String>,
}

impl OutputSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![
            ("name", text(&self.name)),
            ("player_visible", Value::Bool(self.player_visible)),
        ];
        if let Some(display) = &self.display {
            entries.push(("display", text(display)));
        }
        map(entries)
    }
}

/// One `artifacts` entry: a static payload the bundle carries inline.
///
/// `name` is the section's name-table entry — its human identity and the flat
/// filename when `path` is absent. `source` is the file the bytes are read from,
/// relative to the authoring document. `path` is the optional destination in the
/// extracted tree (spec §7.2); declaring it is the only way to express a nested
/// layout such as `src/main.c`, because `names` is flat by design.
///
/// The shape is deliberately one entry per section rather than a map keyed by
/// path: `path` is optional, and a map key would make "no path" unrepresentable
/// without inventing a sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSpec {
    /// Section name; indexes the manifest's `names` table and is the flat filename
    /// when `path` is absent.
    pub name: String,
    /// Payload file, resolved relative to the authoring document's directory.
    pub source: String,
    /// Relative POSIX destination path in the extracted tree (spec §7.2). Absent
    /// means the flat `name`.
    #[serde(default)]
    pub path: Option<String>,
}

/// One `external` entry: a payload whose bytes live behind mirrors, not in the
/// bundle (design §10, spec §5.7).
///
/// `root` is stored as the 32 raw bytes the manifest's `bstr` carries, so the
/// authoring surface cannot hand `ctf pack` a digest of any other length. The YAML
/// spelling accepts `blake3:<64 lowercase hex>` (the form design §10 shows) or the
/// bare 64 digits, which is the one place the design's ellipsis is resolved by
/// implementation rather than text.
///
/// There is deliberately no `path`: an external payload is never extracted from
/// the bundle, so it has no destination in the tree (spec §5.7, §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSpec {
    /// Section name; indexes the manifest's `names` table and keys `external`.
    pub name: String,
    /// Plaintext size in bytes; the record's `len_plain` (M21).
    pub size: u64,
    /// BLAKE3 root of the plaintext (M18, M21).
    pub root: [u8; 32],
    /// Where the payload can be fetched; non-empty, each 1..=2048 bytes (M18).
    pub mirrors: Vec<String>,
}

/// The wire form of an `external` entry, before the digest is decoded.
///
/// Kept separate so the digest error can name `external[i].root`: a field-level
/// deserializer has no access to the list index, and a bare "invalid digest" would
/// leave an author with several entries hunting for the bad one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalSpecDoc {
    name: String,
    size: u64,
    root: String,
    mirrors: Vec<String>,
}

fn deserialize_external_list<'de, D>(deserializer: D) -> Result<Vec<ExternalSpec>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<ExternalSpecDoc>::deserialize(deserializer)?;
    raw.into_iter()
        .enumerate()
        .map(|(i, spec)| {
            let root = parse_external_root(&spec.root).map_err(|reason| {
                <D::Error as serde::de::Error>::custom(format!("`external[{i}].root` {reason}"))
            })?;
            Ok(ExternalSpec {
                name: spec.name,
                size: spec.size,
                root,
                mirrors: spec.mirrors,
            })
        })
        .collect()
}

/// Decode `blake3:<64 lowercase hex>` or bare 64 lowercase hex into 32 bytes.
fn parse_external_root(value: &str) -> Result<[u8; 32], &'static str> {
    let hex = value.strip_prefix("blake3:").unwrap_or(value);
    const SHAPE: &str = "must be 64 lowercase hex digits, optionally prefixed with `blake3:`";
    if hex.len() != 64 {
        return Err(SHAPE);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let [hi, lo] = <[u8; 2]>::try_from(pair).map_err(|_| SHAPE)?;
        *slot = (hex_digit(hi).ok_or(SHAPE)? << 4) | hex_digit(lo).ok_or(SHAPE)?;
    }
    Ok(out)
}

/// One lowercase hex digit. Uppercase is deliberately not accepted: the digest is
/// written as manifest `bstr`, but two spellings of one digest at authoring time
/// would make diagnostics, grep, and diffing disagree for no gain.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// `runtime:` — the runtime contract the future orchestrator consumes (design §2).
///
/// Two shapes, never mixed (spec §7.6, RT2): the single-image shorthand —
/// `image`, `ports`, `resources`, `readiness` — or `containers:` with `routes:`,
/// `empty_dir_mounts:` and `pvc:`. `instancing` and `ttl` are required in both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSpec {
    /// Digest-pinned image reference (single-image shorthand).
    #[serde(default)]
    pub image: Option<String>,
    /// Exposed ports (single-image shorthand).
    #[serde(default)]
    pub ports: Option<Vec<PortSpec>>,
    /// Resource limits (single-image shorthand).
    #[serde(default)]
    pub resources: Option<ResourcesSpec>,
    /// `shared` or `per_team`.
    pub instancing: String,
    /// Instance lifetime, e.g. `30m`.
    pub ttl: String,
    /// Readiness probe (single-image shorthand).
    #[serde(default)]
    pub readiness: Option<ReadinessSpec>,
    /// The pod's containers, in order (format 0.4).
    #[serde(default)]
    pub containers: Option<Vec<ContainerSpec>>,
    /// The instance's HTTP routes (format 0.4).
    #[serde(default)]
    pub routes: Option<Vec<RouteSpec>>,
    /// Scratch volumes (format 0.4).
    #[serde(default)]
    pub empty_dir_mounts: Option<Vec<EmptyDirMountSpec>>,
    /// The persistent volume (format 0.4).
    #[serde(default)]
    pub pvc: Option<PvcSpec>,
}

impl RuntimeSpec {
    /// Whether this runtime uses a key that only exists in the container-list shape,
    /// and therefore needs `runtime_version` and a `crit` entry (RT1).
    pub fn uses_container_list(&self) -> bool {
        self.containers.is_some()
            || self.routes.is_some()
            || self.empty_dir_mounts.is_some()
            || self.pvc.is_some()
    }

    pub(crate) fn to_cbor(&self) -> Value {
        let mut entries = vec![
            ("instancing", text(&self.instancing)),
            ("ttl", text(&self.ttl)),
        ];
        if let Some(image) = &self.image {
            entries.push(("image", text(image)));
        }
        if let Some(ports) = &self.ports {
            entries.push((
                "ports",
                Value::Array(ports.iter().map(PortSpec::to_cbor).collect()),
            ));
        }
        if let Some(resources) = &self.resources {
            entries.push(("resources", resources.to_cbor()));
        }
        if let Some(readiness) = &self.readiness {
            entries.push(("readiness", readiness.to_cbor()));
        }
        if let Some(containers) = &self.containers {
            entries.push((
                "containers",
                Value::Array(containers.iter().map(ContainerSpec::to_cbor).collect()),
            ));
        }
        if let Some(routes) = &self.routes {
            entries.push((
                "routes",
                Value::Array(routes.iter().map(RouteSpec::to_cbor).collect()),
            ));
        }
        if let Some(dirs) = &self.empty_dir_mounts {
            entries.push((
                "empty_dir_mounts",
                Value::Array(dirs.iter().map(EmptyDirMountSpec::to_cbor).collect()),
            ));
        }
        if let Some(pvc) = &self.pvc {
            entries.push(("pvc", pvc.to_cbor()));
        }
        map(entries)
    }
}

/// One `runtime.containers` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerSpec {
    /// `^[a-z0-9-]+$`, unique.
    pub name: String,
    /// Digest-pinned image reference.
    pub image: String,
    /// Static arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Static, non-secret environment. No `CTF_` prefix.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// Exposed ports.
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// Readiness probe.
    #[serde(default)]
    pub readiness: Option<ContainerReadinessSpec>,
    /// Resource requests and limits.
    #[serde(default)]
    pub resources: Option<ContainerResourcesSpec>,
    /// Whether the root filesystem is read-only. Absent means `true`.
    #[serde(default)]
    pub read_only_root_filesystem: Option<bool>,
    /// Receive `/ctf/flag` and `CTF_FLAG` (spec §26). Default `false`.
    #[serde(default)]
    pub inject_flag: bool,
    /// Receive `/ctf/seed` and `CTF_SEED` (spec §26). Default `false`.
    #[serde(default)]
    pub inject_seed: bool,
}

impl ContainerSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![("name", text(&self.name)), ("image", text(&self.image))];
        if !self.args.is_empty() {
            entries.push((
                "args",
                Value::Array(self.args.iter().map(|a| Value::Text(a.clone())).collect()),
            ));
        }
        if !self.env.is_empty() {
            entries.push((
                "env",
                Value::Map(
                    self.env
                        .iter()
                        .map(|(k, v)| (text(k), Value::Text(v.clone())))
                        .collect(),
                ),
            ));
        }
        if !self.ports.is_empty() {
            entries.push((
                "ports",
                Value::Array(self.ports.iter().map(PortSpec::to_cbor).collect()),
            ));
        }
        if let Some(r) = &self.readiness {
            entries.push(("readiness", r.to_cbor()));
        }
        if let Some(r) = &self.resources {
            entries.push(("resources", r.to_cbor()));
        }
        if let Some(b) = self.read_only_root_filesystem {
            entries.push(("read_only_root_filesystem", Value::Bool(b)));
        }
        if self.inject_flag {
            entries.push(("inject_flag", Value::Bool(true)));
        }
        if self.inject_seed {
            entries.push(("inject_seed", Value::Bool(true)));
        }
        map(entries)
    }
}

/// A container's readiness probe: exactly one of `http`, `tcp`, `exec`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerReadinessSpec {
    /// HTTP probe.
    #[serde(default)]
    pub http: Option<HttpProbeSpec>,
    /// TCP probe port.
    #[serde(default)]
    pub tcp: Option<u64>,
    /// Exec probe.
    #[serde(default)]
    pub exec: Option<ExecProbeSpec>,
    /// Probe timeout, e.g. `30s`.
    #[serde(default)]
    pub timeout: Option<String>,
}

/// `readiness.http`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProbeSpec {
    /// Request path, starting with `/`.
    pub path: String,
    /// Port probed.
    pub port: u64,
}

/// `readiness.exec`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecProbeSpec {
    /// The command and its arguments.
    pub command: Vec<String>,
}

impl ContainerReadinessSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = Vec::new();
        if let Some(h) = &self.http {
            entries.push((
                "http",
                map(vec![("path", text(&h.path)), ("port", Value::Uint(h.port))]),
            ));
        }
        if let Some(t) = self.tcp {
            entries.push(("tcp", Value::Uint(t)));
        }
        if let Some(e) = &self.exec {
            entries.push((
                "exec",
                map(vec![(
                    "command",
                    Value::Array(e.command.iter().map(|c| Value::Text(c.clone())).collect()),
                )]),
            ));
        }
        if let Some(t) = &self.timeout {
            entries.push(("timeout", text(t)));
        }
        map(entries)
    }
}

/// A container's resource requests and limits.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerResourcesSpec {
    /// CPU request, e.g. `100m`.
    #[serde(default)]
    pub cpu_request: Option<String>,
    /// CPU limit.
    #[serde(default)]
    pub cpu_limit: Option<String>,
    /// Memory request, e.g. `64Mi`.
    #[serde(default)]
    pub memory_request: Option<String>,
    /// Memory limit.
    #[serde(default)]
    pub memory_limit: Option<String>,
    /// PID limit.
    #[serde(default)]
    pub pids: Option<u64>,
}

impl ContainerResourcesSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = Vec::new();
        for (k, v) in [
            ("cpu_request", &self.cpu_request),
            ("cpu_limit", &self.cpu_limit),
            ("memory_request", &self.memory_request),
            ("memory_limit", &self.memory_limit),
        ] {
            if let Some(v) = v {
                entries.push((k, text(v)));
            }
        }
        if let Some(p) = self.pids {
            entries.push(("pids", Value::Uint(p)));
        }
        map(entries)
    }
}

/// One `runtime.routes` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    /// `^[a-z0-9_]+$`, unique.
    pub name: String,
    /// A port some container declares.
    pub target_port: u64,
    /// Whether this is the primary origin. Default `false`.
    #[serde(default)]
    pub primary: bool,
}

impl RouteSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![
            ("name", text(&self.name)),
            ("target_port", Value::Uint(self.target_port)),
        ];
        if self.primary {
            entries.push(("primary", Value::Bool(true)));
        }
        map(entries)
    }
}

/// One `{container, mount_path}` pair.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    /// A declared container name.
    pub container: String,
    /// An absolute path.
    pub mount_path: String,
}

impl MountSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("container", text(&self.container)),
            ("mount_path", text(&self.mount_path)),
        ])
    }
}

/// One `runtime.empty_dir_mounts` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyDirMountSpec {
    /// `^[a-z0-9-]+$`, unique.
    pub name: String,
    /// Size limit, e.g. `64Mi`.
    pub size_limit: String,
    /// Who mounts it, and where.
    pub mounts: Vec<MountSpec>,
}

impl EmptyDirMountSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("name", text(&self.name)),
            ("size_limit", text(&self.size_limit)),
            (
                "mounts",
                Value::Array(self.mounts.iter().map(MountSpec::to_cbor).collect()),
            ),
        ])
    }
}

/// `runtime.pvc`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PvcSpec {
    /// Requested size, e.g. `1Gi`. Absent means the platform's default.
    #[serde(default)]
    pub size: Option<String>,
    /// A declared container name.
    pub container: String,
    /// An absolute path.
    pub mount_path: String,
}

impl PvcSpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![
            ("container", text(&self.container)),
            ("mount_path", text(&self.mount_path)),
        ];
        if let Some(size) = &self.size {
            entries.push(("size", text(size)));
        }
        map(entries)
    }
}

/// One `runtime.ports` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortSpec {
    /// Container port.
    pub container: u64,
    /// `tcp` or `udp`.
    pub protocol: String,
}

impl PortSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("container", Value::Uint(self.container)),
            ("protocol", text(&self.protocol)),
        ])
    }
}

/// `runtime.resources`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesSpec {
    /// CPU quota, e.g. `"0.5"`.
    pub cpu: String,
    /// Memory limit, e.g. `"256Mi"`.
    pub memory: String,
    /// PID limit.
    pub pids: u64,
}

impl ResourcesSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("cpu", text(&self.cpu)),
            ("memory", text(&self.memory)),
            ("pids", Value::Uint(self.pids)),
        ])
    }
}

/// `runtime.readiness`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessSpec {
    /// TCP port that must accept a connection.
    pub tcp: u64,
    /// Probe timeout, e.g. `30s`.
    pub timeout: String,
}

impl ReadinessSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("tcp", Value::Uint(self.tcp)),
            ("timeout", text(&self.timeout)),
        ])
    }
}

/// `sealed:` — which members are sealed and when they are released.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSpec {
    /// `event_end`, `manual`, or `stage:<id>`.
    pub release: String,
    /// Sealed member names.
    pub members: Vec<String>,
}

impl SealedSpec {
    fn to_cbor(&self) -> Value {
        map(vec![
            ("release", text(&self.release)),
            (
                "members",
                Value::Array(
                    self.members
                        .iter()
                        .map(|m| Value::Text(m.clone()))
                        .collect(),
                ),
            ),
        ])
    }
}

/// `verify:` — the solvability gate's declaration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySpec {
    /// Solver module, by name.
    pub solver: String,
    /// What the solver must output, e.g. `flag`.
    pub expect: String,
    /// Whether the offline gate runs.
    pub offline: bool,
    /// The live gate's contract (design §3, pillar 5).
    #[serde(default)]
    pub live: Option<LiveSpec>,
}

impl VerifySpec {
    fn to_cbor(&self) -> Value {
        let mut entries = vec![
            ("solver", text(&self.solver)),
            ("expect", text(&self.expect)),
            ("offline", Value::Bool(self.offline)),
        ];
        if let Some(l) = &self.live {
            entries.push(("live", l.to_cbor()));
        }
        map(entries)
    }
}

/// `verify.live` — consumed by the orchestrator project, not this one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveSpec {
    /// Re-solve cadence, e.g. `5m`.
    pub interval: String,
}

impl LiveSpec {
    fn to_cbor(&self) -> Value {
        map(vec![("interval", text(&self.interval))])
    }
}

/// `platform:` — the namespaced overlay for fields the format does not own
/// (spec §7.7, ticket 57).
///
/// The format owns the container and the manifest schema; a track level, a storage
/// quota, or a read-only root filesystem is the platform's business. Those fields
/// travel inside one namespace so the format never absorbs a concept it does not
/// own, and a reader that does not know the namespace carries the whole map
/// byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformSpec {
    /// The owning platform's namespace, a reversed domain such as `org.flagfrenzy`.
    /// Absent means [`crate::descriptor::DEFAULT_PLATFORM_NAMESPACE`].
    #[serde(default)]
    pub namespace: Option<String>,
    /// Track level or difficulty, an integer the platform interprets.
    #[serde(default)]
    pub level: Option<i64>,
    /// Forensics-scale storage quota in bytes.
    #[serde(default)]
    pub storage_size: Option<u64>,
    /// Whether the instance's root filesystem is read-only.
    #[serde(default)]
    pub read_only: Option<bool>,
}

impl PlatformSpec {
    fn to_cbor(&self) -> Value {
        let namespace = self
            .namespace
            .clone()
            .unwrap_or_else(|| crate::descriptor::DEFAULT_PLATFORM_NAMESPACE.to_owned());
        let mut fields = Vec::new();
        if let Some(level) = self.level {
            fields.push((
                text("level"),
                if level < 0 {
                    // CBOR major type 1 encodes `-1 - n`.
                    Value::Nint(level.unsigned_abs() - 1)
                } else {
                    Value::Uint(level as u64)
                },
            ));
        }
        if let Some(size) = self.storage_size {
            fields.push((text("storage_size"), Value::Uint(size)));
        }
        if let Some(read_only) = self.read_only {
            fields.push((text("read_only"), Value::Bool(read_only)));
        }
        Value::Map(vec![(Value::Text(namespace), Value::Map(fields))])
    }
}
