//! Whole-file reading and writing: the outside-in order, in one place.
//!
//! Normative: `spec/SPEC.md` §10, the reader conformance procedure. Everything
//! below is the sequence that document mandates, and the sequence matters — each
//! stage depends on values the previous one validated, so a reader that reorders
//! them is checking one structure against another structure's unvalidated claims.

use crate::{
    Compression, Error, HEADER_LEN, Header, Result, SECTION_RECORD_LEN, SectionFlags, SectionKind,
    SectionRecord,
    cbor::Value,
    chunk::{self, ChunkIndex, VerifiedChunkIndex},
    compress,
    crypto::{sign, stream},
    envelope::Envelope,
    footer::{Footer, MIN_FOOTER_LEN, ROOT_LEN, Signing, commitment_root},
    manifest::Manifest,
    section::{parse_table, validate_layout},
    suite::{HybridPublicKey, HybridSigningKey, SuiteError},
};

use std::borrow::Cow;

/// A parsed bundle, borrowing the file it was parsed from.
///
/// Holding the bytes is what lets [`Bundle::section_bytes`] verify a section's root
/// before handing anything back. Design §6 is explicit that no API returns
/// unverified bytes, and an API that returned offsets for the caller to slice would
/// be exactly that API with the check made optional.
#[derive(Debug, Clone)]
pub struct Bundle<'a> {
    file: &'a [u8],
    /// The 64-byte header.
    pub header: Header,
    /// Every section record, in table order. Order carries no meaning (spec §3).
    pub sections: Vec<SectionRecord>,
    /// The footer, with its commitment root already checked against the file.
    pub footer: Footer,
    /// The decoded manifest, already cross-checked against the section table.
    pub manifest: Manifest,
}

impl<'a> Bundle<'a> {
    /// Parse and structurally verify a whole `.ctf` file.
    ///
    /// On success the bundle is **intact**: its commitment root matches its own
    /// header and section table, its manifest matches its root and agrees with the
    /// table, and it has no trailing bytes. It is *not* authentic — see
    /// [`Bundle::signing`].
    pub fn parse(file: &'a [u8]) -> Result<Self> {
        let file_len = file.len() as u64;

        // 1-2. Header, then the two rules that need the real file length.
        let header = Header::parse(file)?;
        header.check_file_len(file_len)?;

        // A 0.1 or 0.2 file has no footer, no manifest schema, and a chunk index of
        // undefined length — spec 0.2 §10.2 forbade inventing any of them. Its
        // header and section table still parse, which is why `Header::parse` accepts
        // it; there is simply nothing here for the rest of this function to read.
        //
        // Note the direction. This is not H14 — the bit is one this build *does*
        // implement, and the file is missing it. `Header::parse` is the backward
        // compatible path and accepts such a file; only the whole-container read
        // needs a container.
        //
        // The bit is the authority on whether the read can proceed, never
        // `version_minor` (§2.3). The minor only picks which refusal reads
        // correctly to an operator: a pre-0.3 file is simply an older format with
        // no footer, manifest, or chunk index, while a 0.3+ file missing the bit is
        // a feature-negotiation inconsistency.
        if header.feat_ro_compat & crate::FEAT_RO_COMPAT_CONTAINER_V1 == 0 {
            if header.version_minor < crate::CONTAINER_V1_MINOR {
                return Err(Error::LegacyContainer {
                    minor: header.version_minor,
                });
            }
            return Err(Error::FeatureRequired {
                class: "ro_compat",
                bits: crate::FEAT_RO_COMPAT_CONTAINER_V1,
            });
        }

        // 3-4. Section table, per-record then whole-table.
        let (table_start, table_end) = header.table_range()?;
        let table_bytes = slice(file, table_start, table_end, "section table")?;
        let sections = parse_table(table_bytes, header.section_table_count)?;
        validate_layout(&sections, &header, file)?;

        // 5. Footer: total_len equality, no trailing bytes, no slack.
        let footer = Footer::parse(file, header.footer_off)?;
        // F10 (§8.1, §20.3): for a suite this build implements, the declared
        // lengths are a property of the suite, never of the file. An unsigned
        // footer has no slots to locate; an unknown suite is not resolved here
        // (§19.1 S1) and its lengths are checked when the primitive is used.
        if !footer.sig_classical.is_empty()
            && let Ok(suite) = crate::suite::suite(header.suite_id)
            && let Ok(role) = suite.signature()
            && (footer.sig_classical.len() != role.classical_signature_len()
                || footer.sig_pq.len() != role.pq_signature_len())
        {
            return Err(Error::SignatureSlotLength {
                suite: header.suite_id,
                classical: footer.sig_classical.len(),
                pq: footer.sig_pq.len(),
            });
        }

        // §19.2 S2/S3: the first point a primitive is needed is the commitment
        // root, so this is where `suite_id` is resolved through the registry. An id
        // absent from it is rejected here, naming the suite; §19.2 S1 is preserved
        // because nothing earlier in this function (or in `Header::parse`) rejects
        // an unknown suite — F10 above reads the registry only to compare slot
        // lengths when the suite *does* resolve.
        crate::suite::suite(header.suite_id)?;

        // 6. The commitment root, over the header and table bytes exactly as they
        //    appear in the file — not as re-serialized from the parsed structs,
        //    which would hash what this build believes rather than what is there.
        let header_bytes = slice(file, 0, u64::from(HEADER_LEN), "header")?;
        if commitment_root(header_bytes, table_bytes) != footer.root {
            return Err(Error::RootMismatch {
                at: "commitment root",
            });
        }

        // 7. The manifest, verified against its own section root before a single
        //    byte of it is decoded. Design §14: nothing acts on unauthenticated
        //    content, and CBOR decoding is acting on it.
        let record = sections
            .iter()
            .find(|r| r.kind == SectionKind::Manifest)
            .ok_or(Error::ManifestCount { got: 0 })?;
        let bytes = Self::verified_bytes(file, record, header.suite_id)?;
        let manifest = Manifest::decode(&bytes)?;
        manifest.validate_against(&sections)?;
        // M26: a container-list `runtime` is format 1.0 (§7.6.1). A header that still
        // says major 0 is a file no 0.3 writer could have made and no 0.3 reader
        // could have understood, so it is refused rather than read half-way.
        if header.version_major < crate::VERSION_MAJOR_CONTAINERS
            && manifest
                .declaration("runtime")
                .is_some_and(crate::runtime::uses_container_list)
        {
            return Err(Error::Manifest {
                what: "manifest declares a container-list `runtime` in a pre-1.0 bundle",
            });
        }

        Ok(Self {
            file,
            header,
            sections,
            footer,
            manifest,
        })
    }

    /// Whether the bundle carries signatures at all.
    ///
    /// [`Signing::Present`] means present, **not verified**. Authenticity comes only
    /// from [`Bundle::verify_signatures`], which needs a trusted public key the
    /// bundle does not carry (spec §8.2).
    pub fn signing(&self) -> Signing {
        self.footer.signing()
    }

    /// Verify both hybrid signatures over the §8.4 transcript with a trusted public
    /// key, returning [`Authentication`](crate::Authentication) only on success.
    ///
    /// This is step 9 of the spec §10 procedure. The trusted key is an input, never
    /// read from the file; an unsigned bundle returns an error rather than a token.
    /// A failure of either component is a failure of the whole.
    pub fn verify_signatures(
        &self,
        public_key: &crate::HybridPublicKey,
    ) -> core::result::Result<crate::Authentication, crate::suite::SuiteError> {
        crate::crypto::sign::verify_footer(self.header.suite_id, &self.footer, public_key)
    }

    /// The section record with this `name_id`, which is a section's identity
    /// (spec §5.1) — never its position in the table.
    pub fn section(&self, name_id: u16) -> Option<&SectionRecord> {
        self.sections.iter().find(|r| r.name_id == name_id)
    }

    /// The canonical record for `record`'s `name_id`, or an error if the caller's
    /// record is not the one this bundle's table holds.
    ///
    /// The serving API takes a `&SectionRecord` rather than a `name_id`, so a caller
    /// can hand in a record it built itself — one whose `root`, `offset`, or
    /// `len_stored` the footer never committed to. Verifying *that* record's own
    /// fields proves nothing about the bundle, so membership is checked first.
    /// `name_id` is unique (T4), so equality with the table's record is membership;
    /// returning the caller's reference rather than the table's keeps the result
    /// tied to the caller's borrow, which is all the callers use it for.
    fn owned<'r>(&self, record: &'r SectionRecord) -> Result<&'r SectionRecord> {
        match self.section(record.name_id) {
            Some(canonical) if canonical == record => Ok(record),
            _ => Err(Error::Inconsistent {
                what: "section record does not belong to this bundle",
            }),
        }
    }

    /// A section's plaintext, verified against its `root` before it is returned.
    ///
    /// This is the **serving boundary**, and the two guards below are here rather
    /// than in [`Bundle::verified_bytes`] on purpose — see that function for why the
    /// distinction is not pedantry.
    ///
    /// `Err` for an external section (its bytes are not here — stream them through
    /// [`chunk::verify_stream`]), for an encrypted one, whose transforms land in
    /// phase 2 along with the key envelopes that make reading it meaningful, for a
    /// section whose kind this build does not implement, and for a sealed section.
    ///
    /// A compressed section is decompressed transparently: the returned [`Cow`]
    /// borrows the file for an uncompressed section and owns the decoded bytes for
    /// one with `comp = 1`. The root check runs over the plaintext either way, so
    /// the caller never sees bytes that were not verified.
    pub fn section_bytes(&self, record: &SectionRecord) -> Result<Cow<'a, [u8]>> {
        // Membership first: a caller-supplied record proves nothing about this
        // bundle until it is shown to be the one the table — and therefore the
        // footer — commits to.
        let record = self.owned(record)?;
        // Spec §10, normative: "A reader MUST NOT serve, execute, decompress, or
        // decrypt a section whose kind it does not implement (§5.2)." §5.2 is
        // equally explicit that `PLAYER_VISIBLE` on an unknown kind "confers nothing
        // on a reader that does not understand it" — so an `OPTIONAL` section with
        // a future kind, plain inline bytes and a valid root must not come back from
        // here merely because it parses.
        if !record.kind.is_known() {
            return Err(Error::Inconsistent {
                what: "a section of a kind this build does not implement is not servable",
            });
        }
        // Belt and braces behind R21. R21 makes `SEALED` with `enc = 0`
        // unrepresentable, so this is unreachable through `Bundle::parse` today —
        // which is exactly why it is cheap to keep. A reader can never legitimately
        // return sealed plaintext, and stating that at the boundary means a future
        // relaxation of R21 cannot silently turn this into a leak.
        if record.flags.sealed() {
            return Err(Error::Inconsistent {
                what: "a SEALED section's plaintext is not readable in this version",
            });
        }
        Self::verified_bytes(self.file, record, self.header.suite_id)
    }

    /// A section's chunk index, verified against the section's `root`.
    ///
    /// `Ok(None)` when the section has no index. The root check happens here rather
    /// than being left to the caller because an unchecked index is worse than none:
    /// per-chunk verification against an attacker's index proves nothing.
    ///
    /// Returns a [`VerifiedChunkIndex`], which is the only type that can check a
    /// chunk — so the ordering C6 requires (reduce the index to the root, then check
    /// chunks) cannot be reversed, and the `chunk_size` the record fixed travels with
    /// the index instead of being re-supplied per call.
    ///
    /// **The index is refused for a section the serving boundary refuses (C8).** An
    /// entry is a chaining value of the section's *plaintext* (spec §9.1), so it is
    /// information about contents a reader must not serve: exposing it for a `SEALED`
    /// section, or for a kind this build does not implement, would hand out a
    /// plaintext-derived guess-confirmation oracle while `section_bytes` refuses the
    /// bytes themselves. This mirrors the guards in [`Bundle::section_bytes`].
    pub fn chunk_index(&self, record: &SectionRecord) -> Result<Option<VerifiedChunkIndex>> {
        let record = self.owned(record)?;
        if !record.kind.is_known() {
            return Err(Error::Inconsistent {
                what: "a section of a kind this build does not implement has no readable chunk index",
            });
        }
        if record.flags.sealed() {
            return Err(Error::Inconsistent {
                what: "a SEALED section's chunk index is not readable in this version",
            });
        }
        let Some((start, end)) = record.index_range()? else {
            return Ok(None);
        };
        let bytes = slice(self.file, start, end, "chunk index")?;
        let count = chunk::chunk_count(record.len_plain, record.chunk_size)?;
        let index = ChunkIndex::parse(bytes, count)?;
        Ok(Some(index.verify_root(&record.root, record.chunk_size)?))
    }

    /// Recover a section's `content_key` from the bundle's `keys` section, using a
    /// recipient's hybrid KEM secret key.
    ///
    /// The envelope naming the section (`name_id`) and the requested context is the
    /// one tried; `expected_context` is `storage`, `seal`, `stage:<n>`, or `holder`
    /// (spec §21). The `keys` section's own plaintext is verified against its root
    /// before it is decoded — nothing acts on unauthenticated content (§10) — and a
    /// wrong secret key or a wrong context fails without distinguishing which.
    ///
    /// **Every element is validated before any envelope is opened** (spec §21.3
    /// EN5). A reader must reject a malformed `keys` section outright, so finding a
    /// usable envelope early cannot skip an invalid one after it.
    ///
    /// One section may be wrapped to several recipients, so more than one envelope
    /// can name the same `(name_id, context)`. Each is tried in file order until one
    /// opens; a failure on an earlier recipient is not final. If no envelope names
    /// this section and context, the error is [`Error::Inconsistent`]; if at least
    /// one did but none opened, it is the last [`Error::Suite`] failure.
    pub fn section_content_key(
        &self,
        record: &SectionRecord,
        recipient_secret_key: &[u8],
        expected_context: &str,
    ) -> Result<[u8; 32]> {
        // Validate the whole section first: §21.3 EN5 is about the section, not
        // about the elements that happen to be read before a match.
        let mut envelopes: Vec<Envelope> = Vec::new();
        for keys in self.sections.iter().filter(|r| r.kind == SectionKind::Keys) {
            let bytes = self.section_bytes(keys)?;
            let value = Value::decode(&bytes)?;
            let entries = value.as_array().ok_or(Error::Inconsistent {
                what: "a keys section's plaintext is not a CBOR array",
            })?;
            for entry in entries {
                envelopes.push(Envelope::from_cbor(entry)?);
            }
        }

        let mut last_error: Option<SuiteError> = None;
        for envelope in envelopes {
            if envelope.name_id == record.name_id && envelope.context == expected_context {
                match envelope.open(
                    recipient_secret_key,
                    self.header.suite_id,
                    self.header.version_major,
                    expected_context,
                ) {
                    Ok(key) => return Ok(key),
                    Err(e) => last_error = Some(e),
                }
            }
        }
        match last_error {
            Some(e) => Err(Error::Suite(e)),
            None => Err(Error::Inconsistent {
                what: "no key envelope for this section and context",
            }),
        }
    }

    /// A section's plaintext, decrypted with `content_key` and verified against its
    /// `root` before it is returned.
    ///
    /// This is the read half of encrypted sections. It is deliberately separate from
    /// [`Bundle::section_bytes`] because it takes a key and because it **must** be
    /// allowed to read a `SEALED` section — that is exactly what a seal key is for,
    /// whereas [`Bundle::section_bytes`] refuses sealed plaintext unconditionally.
    /// An unknown kind is still refused: a key does not make a section
    /// interpretable, only readable.
    ///
    /// The STREAM framing of spec §20.2 is checked per chunk (every chunk
    /// authenticates, the last carries the final flag), `comp = 1` frames are
    /// decompressed to their declared chunk lengths, and the result is hashed against
    /// `root` before it is returned.
    ///
    /// D1 and D2 (spec §5.4) are applied to the section's declared `len_plain` and
    /// `len_stored` **before** the first chunk is decrypted or decompressed. They are
    /// section-level rules, not per-chunk ones: a bomb can be spread across chunks,
    /// and the declared totals are what the section table commits to.
    pub fn decrypt_section_bytes(
        &self,
        record: &SectionRecord,
        content_key: &[u8],
    ) -> Result<Vec<u8>> {
        let record = self.owned(record)?;
        if !record.kind.is_known() {
            return Err(Error::Inconsistent {
                what: "a section of a kind this build does not implement is not decodable",
            });
        }
        if record.flags.contains(SectionFlags::EXTERNAL) {
            return Err(Error::Inconsistent {
                what: "an EXTERNAL section's bytes are not in the file",
            });
        }
        if record.enc != crate::Encryption::AeadStream {
            return Err(Error::Inconsistent {
                what: "section is not encrypted",
            });
        }
        // Spec §10: D1/D2 must be applied to a `comp = 1` section before invoking a
        // decompressor. Checking the declared totals here means the refusal needs no
        // key and happens before any chunk is authenticated.
        if record.comp == Compression::Zstd {
            compress::check_caps(record.len_plain, record.len_stored)?;
        }
        let suite = crate::suite::suite(self.header.suite_id)?;
        let aead = suite.aead()?;
        let end = record
            .offset
            .checked_add(record.len_stored)
            .ok_or(Error::LengthOverflow {
                at: "section range",
            })?;
        let stored = slice(self.file, record.offset, end, "section payload")?;
        let frames = stream::open_chunked_frames(
            aead,
            content_key,
            record.name_id,
            self.header.suite_id,
            record.len_plain,
            stored,
        )?;
        // One STREAM chunk per zstd frame, so a compressed section's chunk count
        // follows its frames, not `len_plain` alone: an empty plaintext is one
        // empty frame (§5.4) and therefore one chunk, where the plain count is
        // zero. A zero-chunk empty body is also accepted: it is what this writer
        // emitted before §5.4 fixed the framing, and both decode to the same
        // empty plaintext, so refusing it would strand an existing file.
        let expected_chunks = if record.comp == Compression::Zstd && record.len_plain == 0 {
            1
        } else {
            chunk::chunk_count(record.len_plain, record.chunk_size)?
        };
        let empty_zstd_body =
            record.comp == Compression::Zstd && record.len_plain == 0 && frames.is_empty();
        if frames.len() as u64 != expected_chunks && !empty_zstd_body {
            return Err(Error::Inconsistent {
                what: "encrypted body has the wrong number of chunks",
            });
        }

        let mut plain = Vec::new();
        for (i, frame) in frames.iter().enumerate() {
            let chunk_start = i as u64 * u64::from(record.chunk_size);
            let want = (record.len_plain - chunk_start).min(u64::from(record.chunk_size));
            match record.comp {
                Compression::None => {
                    if frame.len() as u64 != want {
                        return Err(Error::Inconsistent {
                            what: "encrypted chunk decrypted to the wrong length",
                        });
                    }
                    plain.extend_from_slice(frame);
                }
                Compression::Zstd => {
                    // One zstd frame per chunk (spec §5.4, §20.2): frame *i* MUST
                    // decompress to exactly `min(chunk_size, len_plain − i·chunk_size)`.
                    // Caps were applied to the section totals above, so this is the
                    // exact-length half only.
                    plain.extend_from_slice(&compress::decompress_exact(frame, want)?);
                }
            }
        }

        // §19.2 S2: the registry, not a hard-coded primitive, decides the hash.
        // Every registered suite selects BLAKE3 today, so this is the same digest.
        let digest = crate::suite::suite(self.header.suite_id)?
            .hash()
            .hash(&plain);
        if digest != record.root {
            return Err(Error::SectionRootMismatch {
                name_id: record.name_id,
            });
        }
        Ok(plain)
    }

    /// Verify every inline, unencrypted section against its root.
    ///
    /// Not part of [`Bundle::parse`]: a bundle referencing gigabytes of inline
    /// payload should not be hashed merely to open it, so the cost is the caller's
    /// to ask for.
    ///
    /// A compressed section is decompressed and checked here too — the caps of
    /// [`compress::check_caps`] run before the decoder, so verifying untrusted input
    /// is safe. An encrypted section, and an unknown-kind `comp = 1` section, are
    /// unverifiable by this build.
    ///
    /// An unknown-kind section is hashed but never decompressed (spec §5.2, §10):
    /// hashing is permitted, decompression is not. So `comp = 0` is verified against
    /// its root, while `comp = 1` is counted as unverifiable — its plaintext cannot
    /// be reached without doing the one thing the reader must not do.
    ///
    /// Returns a [`VerifyReport`] rather than a count, because a count cannot
    /// distinguish "checked everything" from "checked what I could". See that
    /// type for why the difference is the whole point.
    ///
    /// **Chunk indices are not part of this pass.** C1–C7 are *on-use* rules
    /// (spec §10): a reader evaluates them when it hands out or relies on an index,
    /// which is [`Bundle::chunk_index`], not while parsing or hashing a file. The
    /// report discloses the number of sections that carry one
    /// ([`VerifyReport::chunk_indices`]) so a caller is not left assuming this pass
    /// checked them.
    pub fn verify_inline_sections(&self) -> Result<VerifyReport> {
        self.verify_inline_sections_with_progress(|_, _| {})
    }

    /// [`Bundle::verify_inline_sections`] with a per-section progress callback.
    ///
    /// The callback receives `(done, total)` after **every** section, including the
    /// ones the pass skips (an `EXTERNAL` section, an encrypted one counted as
    /// unverifiable). Reporting only the sections that were hashed would leave a bar
    /// stuck below 100% for a normal forensics bundle; an operator watching a 40 GB
    /// ingest needs to see the pass advance through what it decided about, not
    /// through what it happened to hash.
    ///
    /// A callback cannot change the verdict: it is called for its side effect and
    /// returns nothing. The returned [`VerifyReport`] is exactly what
    /// [`Bundle::verify_inline_sections`] returns for the same bytes.
    pub fn verify_inline_sections_with_progress<F>(&self, mut on_section: F) -> Result<VerifyReport>
    where
        F: FnMut(usize, usize),
    {
        let mut report = VerifyReport::default();
        let total = self.sections.len();
        for (index, r) in self.sections.iter().enumerate() {
            let done = index.saturating_add(1);
            if r.chunk_index_off != 0 {
                report.chunk_indices += 1;
            }
            if r.flags.contains(SectionFlags::EXTERNAL) {
                report.external += 1;
                on_section(done, total);
                continue;
            }
            // §5.4 D1/D2 are a MUST on the authenticated declaration, and they apply
            // to a compressed encrypted section's declared totals before any key is
            // used (0.13.1). Checking them before the encryption skip keeps an
            // over-cap declaration from being counted as merely unverifiable.
            if r.comp != Compression::None {
                crate::compress::check_caps(r.len_plain, r.len_stored)?;
            }
            if r.enc != crate::Encryption::None {
                report.unverifiable += 1;
                on_section(done, total);
                continue;
            }
            // Spec §10 forbids decompressing a kind this build does not implement.
            // Hashing its stored bytes is still allowed, so only the codec is skipped.
            if !r.kind.is_known() && r.comp != Compression::None {
                report.unverifiable += 1;
                on_section(done, total);
                continue;
            }
            match Self::verified_bytes(self.file, r, self.header.suite_id) {
                Ok(_) => report.verified += 1,
                // A root mismatch is the finding, not a reason to stop: the point of
                // the pass is to tell an operator *which* sections are bad, and a
                // 50-artifact bundle should not need hand-bisecting. Every other
                // failure — truncation, an over-cap codec — still aborts, because it
                // means the structure itself is wrong and the rest of the pass would
                // be guessing.
                Err(Error::SectionRootMismatch { name_id }) => report.mismatches.push(name_id),
                Err(e) => return Err(e),
            }
            on_section(done, total);
        }
        Ok(report)
    }

    /// Hash a section's plaintext and check it against its `root`.
    ///
    /// **Integrity only.** This deliberately does *not* refuse an unknown section
    /// kind, and [`Bundle::section_bytes`] carries that guard instead. Spec §10
    /// forbids serving, executing, decompressing, or decrypting a kind a reader does
    /// not implement — hashing a section against the root the footer already commits
    /// to is none of those four, and refusing to do it would make a bundle *less*
    /// verified for no gain in safety. §5.2's whole point is that a skipped section
    /// is still bounds-checked, still overlap-checked, and still committed; checking
    /// that the commitment actually holds is the follow-through, not a violation.
    ///
    /// Hashing a `comp = 1` unknown-kind section would require decompressing it, so
    /// this function must not be called for one; [`Bundle::verify_inline_sections`]
    /// counts it as unverifiable instead. Callers here are the manifest and
    /// [`Bundle::section_bytes`], both of which have already refused every kind this
    /// build does not implement.
    ///
    /// Consequence: [`Bundle::verify_inline_sections`] verifies uncompressed
    /// unknown-kind sections and counts them as verified, while
    /// [`Bundle::section_bytes`] refuses to hand them to a caller.
    fn verified_bytes(
        file: &'a [u8],
        record: &SectionRecord,
        suite_id: u16,
    ) -> Result<Cow<'a, [u8]>> {
        if record.flags.contains(SectionFlags::EXTERNAL) {
            return Err(Error::Inconsistent {
                what: "an EXTERNAL section's bytes are not in the file",
            });
        }
        if record.enc != crate::Encryption::None {
            return Err(Error::Inconsistent {
                what: "encrypted sections are not readable in this version",
            });
        }
        // Spec §10: never decompress a kind this build does not implement. The
        // guard is here as well as in the caller so the rule cannot be lost by a
        // future call site that forgets to check the kind first.
        if !record.kind.is_known() && record.comp != Compression::None {
            return Err(Error::Inconsistent {
                what: "a compressed section of a kind this build does not implement is not decompressed",
            });
        }
        let end = record
            .offset
            .checked_add(record.len_stored)
            .ok_or(Error::LengthOverflow {
                at: "section range",
            })?;
        let stored = slice(file, record.offset, end, "section payload")?;
        let plain: Cow<'a, [u8]> = match record.comp {
            Compression::None => Cow::Borrowed(stored),
            Compression::Zstd => Cow::Owned(compress::decompress(stored, record.len_plain)?),
        };
        // §19.2 S2: the section root is whatever the resolved suite's hash role
        // produces; the registry decides, not a hard-coded primitive.
        let digest = crate::suite::suite(suite_id)?.hash().hash(&plain);
        if digest != record.root {
            return Err(Error::SectionRootMismatch {
                name_id: record.name_id,
            });
        }
        Ok(plain)
    }
}

/// What a pass over the inline sections actually established.
///
/// Three counts rather than one, because "not verified" has two meanings and
/// collapsing them is how a tool reports success it did not earn. An `external`
/// section's bytes are absent by design, so skipping it is the normal case and
/// says nothing is wrong. An `unverifiable` section's bytes are *right here* and
/// this build cannot check them — encrypted or compressed, both of which land in
/// phase 2 — and that is a reason for a caller to fail rather than to shrug.
///
/// The distinction is what keeps a non-zero exit meaningful: a bundle describing a
/// 40 GB external image is perfectly good and would otherwise fail every run.
///
/// The policy stays with the caller. This type reports; it does not decide, because
/// a phase 2 caller holding the content key can verify exactly what this build
/// counts as unverifiable.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyReport {
    /// Sections hashed and matched against their `root`.
    pub verified: usize,
    /// `EXTERNAL` sections, whose bytes are not in this file. Stream them through
    /// [`chunk::verify_stream`].
    pub external: usize,
    /// Sections whose bytes are in this file and which this build cannot check:
    /// encrypted ones, which need the content key, and unknown-kind `comp = 1`
    /// ones, which would need the decompression §10 forbids. Non-zero means the
    /// file was **not** fully verified.
    pub unverifiable: usize,
    /// Sections carrying a chunk index. C1–C7 are **on-use** rules (spec §9.3,
    /// §10): this pass does not evaluate them — [`Bundle::chunk_index`] does, when
    /// a caller asks for the index. Non-zero here is therefore not a failure, only
    /// a disclosure that index integrity was outside this report.
    pub chunk_indices: usize,
    /// `name_id` of every inline section whose plaintext did not hash to its
    /// `root`. The pass does not stop at the first, because the operator fixing a
    /// bundle needs the whole list; the `name_id` is a number, never attacker text,
    /// so naming it is not an oracle (spec §13).
    pub mismatches: Vec<u16>,
}

fn slice<'a>(file: &'a [u8], start: u64, end: u64, what: &'static str) -> Result<&'a [u8]> {
    let (s, e) = (usize::try_from(start), usize::try_from(end));
    let (Ok(s), Ok(e)) = (s, e) else {
        return Err(Error::ExceedsFile {
            at: what,
            end,
            file_len: file.len() as u64,
        });
    };
    file.get(s..e).ok_or(Error::ExceedsFile {
        at: what,
        end,
        file_len: file.len() as u64,
    })
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// Where a section's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// Stored in the file.
    Inline(&'a [u8]),
    /// The plaintext of a `keys` section (kind 7): the writer fills it from the key
    /// envelopes it produced for every encrypted section in this bundle
    /// (`spec/SPEC.md` §21.3). A `keys` section carries no data of its own — it is
    /// the delivery mechanism for the content keys of the sections around it — so
    /// the caller reserves its `name_id` and the writer supplies the bytes.
    Envelopes,
    /// Stored elsewhere. The writer never sees the bytes, only what commits to
    /// them — which is the whole point: a `.ctf` describing a 40 GB image stays
    /// small enough to mail.
    External {
        len_plain: u64,
        root: [u8; ROOT_LEN],
    },
}

/// One recipient a section's `content_key` is wrapped to.
///
/// `context` is one of `storage`, `seal`, `stage:<n>`, or `holder` (design §7,
/// spec §21). `public_key` is the recipient's hybrid KEM public key
/// (`X25519 ‖ ML-KEM-768`), the same bytes [`crate::suite::Kem::generate`] hands
/// back and [`crate::envelope::Envelope::open`] unwraps with the matching secret key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipient<'a> {
    /// The recipient context, bound into the envelope and its KEM transcript.
    pub context: &'a str,
    /// The recipient's hybrid KEM public key.
    pub public_key: &'a [u8],
}

/// Encryption for one section (`spec/SPEC.md` §20.2, §21).
///
/// When a [`SectionSpec`] carries one of these, the writer compresses and then
/// seals the payload, and wraps that content key to every recipient here as a key
/// envelope. The envelopes are collected into the bundle's `keys` section.
///
/// The content key is fresh random by default (spec §20.2), which is what makes
/// re-encrypting under an unchanged `name_id` safe. [`EncryptionSpec::content_key`]
/// overrides that for the one case the spec derives a key instead of drawing one: a
/// **stage-gated** section is encrypted under `stage_key(flag(N−1), N)` (spec
/// §22.4), because that derivation *is* the gate. Such a section needs no envelope —
/// the key is recomputed from the flag the player submits, not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionSpec<'a> {
    /// The recipients the content key is wrapped to. Empty is legal — a stage-gated
    /// section has none, and a caller may hold the content key itself — but then
    /// nothing in the bundle can recover it, so the section is unreadable by anyone
    /// but that caller.
    pub recipients: &'a [Recipient<'a>],
    /// A caller-supplied content key, or `None` to draw a fresh random one. Supplied
    /// only for a derived stage key (spec §22.4); a fresh key is the default and the
    /// rule everywhere else.
    pub content_key: Option<[u8; 32]>,
}

/// One section to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSpec<'a> {
    pub kind: SectionKind,
    /// The section's identity. Must index the manifest's name table and must be
    /// unique; a rewriter must never reassign it (spec §5.1).
    pub name_id: u16,
    pub flags: SectionFlags,
    /// `0` for a single unit. A non-zero value emits a chunk index whenever the
    /// section spans two chunks or more.
    pub chunk_size: u32,
    /// zstd compression of the inline payload (spec §5.4). [`Compression::Zstd`]
    /// frames per chunk, so a chunk decodes without its predecessors. The manifest
    /// must never use it (R20); the writer's parse-back catches that.
    pub comp: Compression,
    pub payload: Payload<'a>,
    /// A precomputed chunk index, as raw `count × 32` chaining-value bytes
    /// (`spec/SPEC.md` §9.1). Only meaningful for an `EXTERNAL` section, whose
    /// payload the writer never sees and therefore cannot index itself; the index
    /// is what lets a mirror transfer be verified per chunk (§9.4). The writer
    /// parses it, checks it reduces to `root`, and emits it.
    ///
    /// `None` for an inline section (the writer indexes the payload itself) and for
    /// an external section with no index.
    pub chunk_index: Option<&'a [u8]>,
    /// Encrypt this section's inline payload (`enc = 1`, spec §20.2). `None` emits a
    /// plaintext section, exactly as before encryption existed.
    pub encryption: Option<EncryptionSpec<'a>>,
}

impl<'a> SectionSpec<'a> {
    /// An inline, unencrypted, uncompressed section.
    pub fn inline(kind: SectionKind, name_id: u16, flags: SectionFlags, bytes: &'a [u8]) -> Self {
        Self {
            kind,
            name_id,
            flags,
            chunk_size: 0,
            comp: Compression::None,
            payload: Payload::Inline(bytes),
            chunk_index: None,
            encryption: None,
        }
    }

    /// The `keys` section the writer fills with the envelopes it produced for the
    /// bundle's encrypted sections. `name_id` must index a `names` entry in the
    /// manifest the caller supplies, exactly like any other section.
    pub fn envelopes(kind: SectionKind, name_id: u16) -> Self {
        Self {
            kind,
            name_id,
            flags: SectionFlags::empty(),
            chunk_size: 0,
            comp: Compression::None,
            payload: Payload::Envelopes,
            chunk_index: None,
            encryption: None,
        }
    }

    /// Chunk this section, so it carries a verified-streaming index.
    pub fn chunked(mut self, chunk_size: u32) -> Self {
        self.chunk_size = chunk_size;
        self
    }

    /// Compress this section's inline payload with zstd.
    pub fn compressed(mut self) -> Self {
        self.comp = Compression::Zstd;
        self
    }

    /// Encrypt this section's inline payload with a fresh content key, wrapping it
    /// to `recipients` (spec §20.2, §21). Requires a non-zero `chunk_size` (R15), so
    /// combine it with [`SectionSpec::chunked`].
    pub fn encrypted(mut self, recipients: &'a [Recipient<'a>]) -> Self {
        self.encryption = Some(EncryptionSpec {
            recipients,
            content_key: None,
        });
        self
    }

    /// Encrypt this section with an explicit content key, for the stage-gating case
    /// where the key is derived rather than drawn (spec §22.4). Requires a non-zero
    /// `chunk_size` (R15).
    pub fn encrypted_with_key(
        mut self,
        content_key: [u8; 32],
        recipients: &'a [Recipient<'a>],
    ) -> Self {
        self.encryption = Some(EncryptionSpec {
            recipients,
            content_key: Some(content_key),
        });
        self
    }

    /// Attach a precomputed chunk index to an `EXTERNAL` section.
    ///
    /// The bytes are the raw entry array of `spec/SPEC.md` §9.1. The writer parses
    /// them and requires that they reduce to the section's `root`, so a caller
    /// cannot emit an index the reader would reject at use.
    pub fn with_chunk_index(mut self, index: &'a [u8]) -> Self {
        self.chunk_index = Some(index);
        self
    }
}

/// Write a complete, unsigned `.ctf` file.
///
/// Layout: header, payloads on 4096-byte boundaries, chunk indices, section table,
/// footer. That order is a writer's choice, not a rule — spec §3 leaves layout free
/// precisely so a writer streaming a multi-gigabyte payload need not buffer to learn
/// sizes.
///
/// The result is parsed back before it is returned. A writer that can emit a file
/// its own reader rejects is a bug generator for every downstream implementation,
/// and the check costs one pass over a file already in memory.
///
/// **The output is unsigned.** Both signature slots are empty, so
/// [`Bundle::signing`] reports [`Signing::Unsigned`] and nothing may treat the
/// result as authentic. An unsigned bundle is a valid intermediate state; sign it
/// with [`sign_bundle`] or produce a signed file directly with
/// [`write_signed_bundle`].
pub fn write_bundle(suite_id: u16, sections: &[SectionSpec<'_>]) -> Result<Vec<u8>> {
    // §19.2 S2/S3: resolve the suite at entry, whether or not a section is
    // encrypted. Section roots are the suite's hash role (the footer commitment is
    // BLAKE3 by §8.3), so writing under an unregistered id would produce a file
    // this writer's own read-back refuses. Failing here makes `ctf pack --suite 99` fail at pack
    // time instead of emitting such a file.
    let suite = crate::suite::suite(suite_id)?;
    // Fixed before sealing: an envelope binds the bundle's `version_major` (§21.1),
    // so a 1.0 bundle must be sealed under 1, not under the baseline 0.
    let (version_major, version_minor) = declared_version(sections);

    if sections.len() > crate::MAX_SECTIONS as usize {
        return Err(Error::TooManySections {
            got: sections.len() as u32,
            max: crate::MAX_SECTIONS,
        });
    }

    // Pre-pass: seal every encrypted section and collect the envelopes that
    // deliver its fresh content key. This runs before the layout pass because the
    // `keys` section carries the envelopes of every encrypted section, wherever
    // those sections sit in the file (spec §21.3).
    let any_encryption = sections.iter().any(|s| s.encryption.is_some());
    let aead: Option<&'static dyn crate::suite::Aead> = if any_encryption {
        Some(suite.aead()?)
    } else {
        None
    };
    let mut envelopes: Vec<Envelope> = Vec::new();
    let mut sealed_bodies: Vec<Option<Vec<u8>>> = Vec::with_capacity(sections.len());
    for s in sections {
        match (&s.payload, &s.encryption) {
            (Payload::Inline(bytes), Some(spec)) => {
                let aead = aead.ok_or(Error::Inconsistent {
                    what: "encryption requested without a resolved AEAD",
                })?;
                sealed_bodies.push(Some(encrypt_section(
                    aead,
                    suite_id,
                    version_major,
                    s.name_id,
                    s.chunk_size,
                    s.comp,
                    bytes,
                    spec,
                    &mut envelopes,
                )?));
            }
            (_, Some(_)) => {
                return Err(Error::Inconsistent {
                    what: "only an inline section can be encrypted",
                });
            }
            _ => sealed_bodies.push(None),
        }
    }

    // The `keys` section's plaintext, rendered once from the collected envelopes
    // (spec §21.3). A bundle with envelopes but no `keys` section could never be
    // opened, so that combination is refused rather than emitted.
    let envelope_payload = if sections
        .iter()
        .any(|s| matches!(s.payload, Payload::Envelopes))
    {
        Some(
            Value::Array(envelopes.iter().map(Envelope::to_cbor).collect())
                .encode()
                .map_err(|_| Error::Inconsistent {
                    what: "envelope CBOR encoding failed",
                })?,
        )
    } else {
        if !envelopes.is_empty() {
            return Err(Error::Inconsistent {
                what: "an encrypted section's key envelope needs a keys section to carry it",
            });
        }
        None
    };

    // Pass 1: place payloads and build the records.
    let mut body: Vec<u8> = Vec::new();
    let mut records: Vec<SectionRecord> = Vec::with_capacity(sections.len());
    let mut indices: Vec<(usize, ChunkIndex)> = Vec::new();

    for (i, s) in sections.iter().enumerate() {
        // A precomputed index belongs to an EXTERNAL section: an inline section's
        // payload is right here and the writer indexes it itself, and an encrypted
        // section has no plaintext-verifiable index to carry.
        if s.chunk_index.is_some() && !matches!(s.payload, Payload::External { .. }) {
            return Err(Error::Inconsistent {
                what: "a precomputed chunk index was supplied for a non-external section",
            });
        }

        // The chunk index, when there is one, is built or adopted here and written
        // in pass 2. It is also where `root` comes from: the merge of the entries
        // *is* `BLAKE3(plaintext)` (spec §9.2), so hashing the plaintext again
        // would be the same work done twice (ticket 85).
        let mut index: Option<ChunkIndex> = None;
        let (offset, len_stored, len_plain, root, enc) = match s.payload {
            Payload::External { len_plain, root } => {
                if let Some(bytes) = s.chunk_index {
                    let count = chunk::chunk_count(len_plain, s.chunk_size)?;
                    let parsed = ChunkIndex::parse(bytes, count)?;
                    // Refuse to emit an index a reader would reject at use: the
                    // writer's own parse-back does not apply C4 (the C rules are
                    // on-use, spec §10), so the check belongs here.
                    parsed.clone().verify_root(&root, s.chunk_size)?;
                    index = Some(parsed);
                }
                (0, 0, len_plain, root, crate::Encryption::None)
            }
            Payload::Envelopes => {
                let bytes = envelope_payload.as_deref().unwrap_or(&[]);
                // `comp` applies here like any other inline payload: the record
                // says `comp = 1`, so the stored bytes must be zstd frames of the
                // envelope CBOR. `len_plain` and `root` still describe the
                // uncompressed bytes (spec §5.4). This branch never encrypts — the
                // pre-pass refuses `Payload::Envelopes` with an encryption spec —
                // so there is no sealed body to copy.
                let stored: Cow<'_, [u8]> = match s.comp {
                    Compression::None => Cow::Borrowed(bytes),
                    Compression::Zstd => Cow::Owned(compress::compress(bytes, s.chunk_size)?),
                };
                pad_to(&mut body, crate::PAYLOAD_ALIGN)?;
                let offset = u64::from(HEADER_LEN) + body.len() as u64;
                body.extend_from_slice(&stored);
                (
                    offset,
                    stored.len() as u64,
                    bytes.len() as u64,
                    *blake3::hash(bytes).as_bytes(),
                    crate::Encryption::None,
                )
            }
            Payload::Inline(bytes) => {
                if let Some(sealed) = sealed_bodies.get(i).and_then(Option::as_ref) {
                    // The body is already compressed (if `comp = 1`) and then
                    // encrypted (spec §5.4: compress, then encrypt). `len_plain`
                    // and `root` still describe the plaintext, so the commitment is
                    // independent of the transform.
                    pad_to(&mut body, crate::PAYLOAD_ALIGN)?;
                    let offset = u64::from(HEADER_LEN) + body.len() as u64;
                    body.extend_from_slice(sealed);
                    (
                        offset,
                        sealed.len() as u64,
                        bytes.len() as u64,
                        *blake3::hash(bytes).as_bytes(),
                        crate::Encryption::AeadStream,
                    )
                } else {
                    // Compress before placing: `len_plain` stays the pre-compression
                    // length and `root` commits to the plaintext (spec §5.4), so
                    // compression is invisible to the commitment.
                    let stored: Cow<'_, [u8]> = match s.comp {
                        Compression::None => Cow::Borrowed(bytes),
                        Compression::Zstd => Cow::Owned(compress::compress(bytes, s.chunk_size)?),
                    };
                    pad_to(&mut body, crate::PAYLOAD_ALIGN)?;
                    let offset = u64::from(HEADER_LEN) + body.len() as u64;
                    body.extend_from_slice(&stored);
                    let len_plain = bytes.len() as u64;
                    let (root, built) =
                        if s.chunk_size != 0 && chunk::chunk_count(len_plain, s.chunk_size)? >= 2 {
                            let idx = ChunkIndex::build(bytes, s.chunk_size)?;
                            let root =
                                chunk::root_from_cvs(idx.entries()).ok_or(Error::Inconsistent {
                                    what: "a chunked section's index did not reduce to a root",
                                })?;
                            (root, Some(idx))
                        } else {
                            (*blake3::hash(bytes).as_bytes(), None)
                        };
                    index = built;
                    (
                        offset,
                        stored.len() as u64,
                        len_plain,
                        root,
                        crate::Encryption::None,
                    )
                }
            }
        };
        if let Some(idx) = index {
            indices.push((records.len(), idx));
        }
        records.push(SectionRecord {
            kind: s.kind,
            name_id: s.name_id,
            flags: s.flags,
            enc,
            comp: s.comp,
            offset,
            len_stored,
            len_plain,
            chunk_size: s.chunk_size,
            chunk_index_off: 0,
            root,
        });
    }

    // Pass 2: the chunk indices, after the payloads so a streaming writer could
    // emit them once it knows each section's length.
    for (i, index) in &indices {
        pad_to(&mut body, crate::TABLE_ALIGN)?;
        let off = u64::from(HEADER_LEN) + body.len() as u64;
        body.extend_from_slice(&index.to_bytes());
        records
            .get_mut(*i)
            .ok_or(Error::Inconsistent {
                what: "chunk index refers to a section that was not written",
            })?
            .chunk_index_off = off;
    }

    // Pass 3: the table, then the footer, then the commitment over both.
    pad_to(&mut body, crate::TABLE_ALIGN)?;
    let section_table_off = u64::from(HEADER_LEN) + body.len() as u64;
    let mut table_bytes = Vec::with_capacity(records.len() * SECTION_RECORD_LEN);
    for r in &records {
        table_bytes.extend_from_slice(&r.to_bytes());
    }
    body.extend_from_slice(&table_bytes);

    let footer_off = u64::from(HEADER_LEN) + body.len() as u64;
    let header = Header {
        version_major,
        version_minor,
        suite_id,
        flags: 0,
        section_table_count: records.len() as u32,
        section_table_off,
        footer_off,
        feat_incompat: 0,
        feat_ro_compat: crate::FEAT_RO_COMPAT_CONTAINER_V1,
    };
    let header_bytes = header.to_bytes();
    let footer = Footer {
        root: commitment_root(&header_bytes, &table_bytes),
        sig_classical: Vec::new(),
        sig_pq: Vec::new(),
        total_len: footer_off + MIN_FOOTER_LEN,
    };

    let mut file = Vec::with_capacity(footer.total_len as usize);
    file.extend_from_slice(&header_bytes);
    file.extend_from_slice(&body);
    file.extend_from_slice(&footer.to_bytes()?);

    Bundle::parse(&file)?;
    Ok(file)
}

/// Seal one inline section's plaintext and wrap its fresh content key to every
/// recipient, appending the resulting envelopes to `envelopes`.
///
/// The order is **compress, then encrypt** (spec §5.4). With `comp = 1` each chunk
/// is one zstd frame and is sealed as its own STREAM chunk, which is the
/// `comp = 1` + `enc = 1` composition of spec §20.2: `len_plain` in the AAD stays
/// the total decompressed length, and each frame's compressed length is carried in
/// the `u32_le(ct_len)` prefix rather than stored.
///
/// A fresh `content_key` is drawn per call and never reused (spec §20.2); it is what
/// makes re-encrypting under an unchanged `name_id` safe. The key travels only
/// inside the envelopes, so it never appears in the file.
#[allow(clippy::too_many_arguments)]
fn encrypt_section(
    aead: &dyn crate::suite::Aead,
    suite_id: u16,
    version_major: u16,
    name_id: u16,
    chunk_size: u32,
    comp: Compression,
    plaintext: &[u8],
    spec: &EncryptionSpec<'_>,
    envelopes: &mut Vec<Envelope>,
) -> Result<Vec<u8>> {
    // R15: STREAM is defined over a chunk sequence, so an encrypted section must be
    // chunked. A zero chunk size would leave the nonce counter undefined.
    if chunk_size == 0 {
        return Err(Error::Inconsistent {
            what: "an encrypted section requires a non-zero chunk_size",
        });
    }
    let content_key = match spec.content_key {
        // A stage-gated section derives its content key from the previous stage's
        // flag (spec §22.4); the derivation is the gate, so the key is not random.
        Some(key) => key,
        None => {
            let fresh = stream::fresh_content_key(aead)?;
            fresh
                .as_slice()
                .try_into()
                .map_err(|_| Error::Inconsistent {
                    what: "content key is not the frozen 32-byte size",
                })?
        }
    };
    let len_plain = plaintext.len() as u64;
    let body = match comp {
        Compression::None => {
            stream::seal_chunked(aead, &content_key, name_id, suite_id, chunk_size, plaintext)?
        }
        Compression::Zstd => {
            let frames = compress::compress_frames(plaintext, chunk_size)?;
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            stream::seal_chunked_frames(aead, &content_key, name_id, suite_id, len_plain, &refs)?
        }
    };
    for recipient in spec.recipients {
        envelopes.push(crate::envelope::seal(
            &content_key,
            recipient.public_key,
            suite_id,
            version_major,
            name_id,
            recipient.context,
        )?);
    }
    Ok(body)
}

/// Sign an unsigned bundle in place: produce both hybrid signatures over the §8.4
/// transcript and append them to the footer.
///
/// The result changes no byte outside the footer. The header, the section table, and
/// every payload are copied verbatim, so the commitment root — which covers the
/// header and table — is unchanged. The footer necessarily grows: its two length
/// fields locate the signature slots, and `total_len` grows with them. All three are
/// inside the transcript (spec §8.4), which is why signing is a two-pass operation:
/// the lengths must be fixed before the bytes they describe can be signed.
///
/// `public_key` is taken so the output can be verified before it is returned. A
/// writer that can emit a file a verifier rejects is the same bug generator
/// [`write_bundle`] refuses to be, and a mismatched keypair is the one way signing
/// itself can go wrong.
///
/// An already-signed bundle is rejected rather than re-signed: re-signing would have
/// to strip the old signatures first, and a caller who wants that is really asking
/// for a rewrite, which spec §4.4 governs.
///
/// The same rule refuses a file whose `feat_ro_compat` carries a bit this build does
/// not implement: signing is a rewrite, and an unimplemented feature's bytes cannot be
/// preserved. The refusal is automatic, not left to the operator (§4.4).
pub fn sign_bundle(
    file: &[u8],
    signing_key: &HybridSigningKey,
    public_key: &HybridPublicKey,
) -> Result<Vec<u8>> {
    let bundle = Bundle::parse(file)?;
    if !bundle.header.may_rewrite() {
        return Err(Error::ReadOnlyBundle {
            what: "signing would rewrite a header carrying an unimplemented feat_ro_compat bit",
        });
    }
    if bundle.signing() != Signing::Unsigned {
        return Err(Error::Inconsistent {
            what: "bundle already carries signatures",
        });
    }

    let suite = crate::suite::suite(bundle.header.suite_id)?;
    let role = suite.signature()?;
    let cls = u32::try_from(role.classical_signature_len()).map_err(|_| Error::LengthOverflow {
        at: "signature length",
    })?;
    let pq = u32::try_from(role.pq_signature_len()).map_err(|_| Error::LengthOverflow {
        at: "signature length",
    })?;

    let footer_off = bundle.header.footer_off;
    let total_len = footer_off
        .checked_add(MIN_FOOTER_LEN)
        .and_then(|n| n.checked_add(u64::from(cls)))
        .and_then(|n| n.checked_add(u64::from(pq)))
        .ok_or(Error::LengthOverflow {
            at: "signed file length",
        })?;

    let signature = sign::sign_footer(
        bundle.header.suite_id,
        &bundle.footer.root,
        total_len,
        cls,
        pq,
        signing_key,
    )?;
    let footer = Footer {
        root: bundle.footer.root,
        sig_classical: signature.classical,
        sig_pq: signature.pq,
        total_len,
    };

    let split = usize::try_from(footer_off).map_err(|_| Error::LengthOverflow {
        at: "signed file length",
    })?;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(file.get(..split).ok_or(Error::ExceedsFile {
        at: "footer",
        end: footer_off,
        file_len: file.len() as u64,
    })?);
    out.extend_from_slice(&footer.to_bytes()?);

    // Parse-back and verify, exactly as `write_bundle` parses its own output: a
    // signer that can emit a file a verifier rejects is worse than no signer.
    let signed = Bundle::parse(&out)?;
    signed.verify_signatures(public_key)?;
    Ok(out)
}

/// Write a complete, signed `.ctf` file: [`write_bundle`] followed by
/// [`sign_bundle`].
///
/// The unsigned form remains a valid intermediate state and is what
/// [`write_bundle`] emits; this is the convenience for a caller that already holds
/// the signing key.
pub fn write_signed_bundle(
    suite_id: u16,
    sections: &[SectionSpec<'_>],
    signing_key: &HybridSigningKey,
    public_key: &HybridPublicKey,
) -> Result<Vec<u8>> {
    let unsigned = write_bundle(suite_id, sections)?;
    sign_bundle(&unsigned, signing_key, public_key)
}

/// Zero-pad `body` so the next byte written lands on `align`, counting from the
/// start of the file — hence the `HEADER_LEN` offset. Padding is zeroed rather than
/// left uninitialized because spec §3 says a writer SHOULD zero bytes belonging to
/// no structure, and uninitialized padding is how files leak heap.
fn pad_to(body: &mut Vec<u8>, align: u64) -> Result<()> {
    let pos = u64::from(HEADER_LEN)
        .checked_add(body.len() as u64)
        .ok_or(Error::LengthOverflow { at: "file length" })?;
    let rem = pos % align;
    if rem != 0 {
        let pad = usize::try_from(align - rem)
            .map_err(|_| Error::LengthOverflow { at: "file length" })?;
        body.resize(body.len() + pad, 0);
    }
    Ok(())
}

/// The format version a bundle is stamped with: `(version_major, version_minor)`.
///
/// The baseline is 0.3 — [`crate::VERSION_MAJOR`], [`crate::VERSION_MINOR`] — so a
/// bundle that does not use the container-list runtime keeps its exact header bytes
/// and both goldens stay byte-identical. A manifest whose `runtime` declares
/// `containers`, `routes`, `empty_dir_mounts` or `pvc` is stamped format 1.0
/// (spec §7.6.1): the major version is what makes every pre-1.0 reader refuse it.
fn declared_version(sections: &[SectionSpec<'_>]) -> (u16, u16) {
    let containers = sections
        .iter()
        .filter(|s| s.kind == SectionKind::Manifest)
        .find_map(|s| match s.payload {
            Payload::Inline(bytes) => Value::decode(bytes).ok(),
            _ => None,
        })
        .and_then(|m| m.get("runtime").map(crate::runtime::uses_container_list))
        .unwrap_or(false);
    if containers {
        (
            crate::VERSION_MAJOR_CONTAINERS,
            crate::VERSION_MINOR_CONTAINERS,
        )
    } else {
        (crate::VERSION_MAJOR, crate::VERSION_MINOR)
    }
}
