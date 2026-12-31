use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::chimp128::{
    decode_chimp128_with_workspace, encode_chimp128_with_workspace, SuffixIndexWorkspace,
};
use crate::crc32c::{crc32c, Crc32cHasher};
use crate::dod::{decode_dod, encode_dod};
use crate::error::Error;
use crate::format::{
    compute_zone_map, fold_zone_map_aggregate, parse_block_header, parse_file_header,
    BlockDirectoryEntry, BlockHeader, FileHeader, RangeAggregate, SampleBits, Timestamp,
    TimestampIndex, TimestampSpan, TsKind, ZoneMapSegment, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES,
    COMMIT_MAGIC, FILE_HEADER_BYTES, MAX_BLOCKS_PER_FILE, MAX_FILE_BYTES, MAX_QUERY_RESULT_SAMPLES,
};

/// Statistics returned by [`StoreReader::query_bits`] and [`StoreReader::query_f64`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryStats {
    pub blocks_total: u32,
    pub blocks_scanned: u32,
    pub blocks_pruned: u32,
    pub payload_bytes_read: u64,
    pub payload_bytes_skipped: u64,
    pub samples_decoded: u64,
    pub samples_returned: u64,
}

/// Verification summary returned by [`StoreReader::verify_all`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub file_bytes: u64,
    pub blocks_verified: u32,
    pub samples_verified: u64,
    pub payload_bytes_verified: u64,
}

/// Durable append sink abstraction implemented for [`std::fs::File`].
pub trait SyncWrite: Write {
    fn sync_all(&mut self) -> io::Result<()>;
    fn rollback_len(&mut self, len: u64) -> io::Result<()>;
}

impl SyncWrite for File {
    fn sync_all(&mut self) -> io::Result<()> {
        File::sync_all(self)
    }

    fn rollback_len(&mut self, len: u64) -> io::Result<()> {
        File::set_len(self, len)
    }
}

/// Single-writer, append-only store writer.
///
/// Single-writer contract: concurrent writers to the same path are explicitly out of scope.
/// Files are opened in POSIX append mode (`O_APPEND`) so an accidental second writer cannot
/// overwrite an acknowledged block in place and instead fails closed with duplicate `block_seq`.
pub struct StoreWriter<W: SyncWrite = File> {
    sink: W,
    file_header: FileHeader,
    next_block_seq: u32,
    prev_max_ts: Option<Timestamp>,
    committed_offset: u64,
    poisoned: bool,
    workspace: SuffixIndexWorkspace,
}

impl StoreWriter<File> {
    /// Creates a brand-new store file using `create_new` (`O_EXCL`), writes and syncs the
    /// 32-byte header, and fsyncs the parent directory.
    pub fn create(
        path: impl AsRef<Path>,
        ts_kind: TsKind,
        block_capacity: u32,
    ) -> Result<Self, Error> {
        let path = path.as_ref();
        let file_header = FileHeader::new(ts_kind, block_capacity)?;
        let header_bytes = file_header.to_bytes();

        let mut file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(path)?;
        file.write_all(&header_bytes)?;
        file.sync_all()?;

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = File::open(parent)?;
        dir.sync_all()?;

        Ok(Self {
            sink: file,
            file_header,
            next_block_seq: 0,
            prev_max_ts: None,
            committed_offset: FILE_HEADER_BYTES as u64,
            poisoned: false,
            workspace: SuffixIndexWorkspace::new(),
        })
    }

    /// Reopens an existing store file for appending after running full framing, torn-tail,
    /// and final-block CRC verification. Refuses torn tails fail-closed without modifying the file.
    pub fn open_append(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let read_file = File::open(path)?;
        let reader = StoreReader::open(read_file)?;
        let file_header = *reader.file_header();
        let next_block_seq = reader.blocks().len() as u32;
        let prev_max_ts = reader.blocks().last().map(|b| b.max_ts);
        let committed_offset = reader.file_len();
        drop(reader);

        let write_file = OpenOptions::new().append(true).open(path)?;
        Ok(Self {
            sink: write_file,
            file_header,
            next_block_seq,
            prev_max_ts,
            committed_offset,
            poisoned: false,
            workspace: SuffixIndexWorkspace::new(),
        })
    }
}

impl<W: SyncWrite> StoreWriter<W> {
    /// Constructs a writer over a custom [`SyncWrite`] sink (useful for deterministic fault injection).
    pub fn with_sink(
        file_header: FileHeader,
        next_block_seq: u32,
        prev_max_ts: Option<Timestamp>,
        committed_offset: u64,
        sink: W,
    ) -> Self {
        Self {
            sink,
            file_header,
            next_block_seq,
            prev_max_ts,
            committed_offset,
            poisoned: false,
            workspace: SuffixIndexWorkspace::new(),
        }
    }

    pub fn file_header(&self) -> &FileHeader {
        &self.file_header
    }

    pub fn blocks_written(&self) -> u32 {
        self.next_block_seq
    }

    pub fn committed_offset(&self) -> u64 {
        self.committed_offset
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Appends bit-exact samples partitioned into `block_capacity` chunks.
    ///
    /// All-or-nothing validation: every sample and chunk is validated and encoded in memory
    /// before any bytes are written. On any I/O error, the writer attempts best-effort
    /// truncation back to `committed_offset` and poisons itself against further writes.
    pub fn append_bits(&mut self, samples: &[SampleBits]) -> Result<Vec<BlockHeader>, Error> {
        if self.poisoned {
            return Err(Error::WriterPoisoned);
        }
        if samples.is_empty() {
            return Ok(Vec::new());
        }

        let ts_kind = self.file_header.ts_kind;
        for s in samples {
            if s.ts.kind() != ts_kind {
                return Err(Error::TimestampKindMismatch {
                    expected: ts_kind,
                    actual: s.ts.kind(),
                });
            }
        }

        let cap = self.file_header.block_capacity as usize;
        let num_chunks = samples.len().div_ceil(cap);
        let projected_blocks = u64::from(self.next_block_seq) + (num_chunks as u64);
        if projected_blocks > u64::from(MAX_BLOCKS_PER_FILE) {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_BLOCKS_PER_FILE",
                actual: projected_blocks,
                max: u64::from(MAX_BLOCKS_PER_FILE),
            });
        }

        let mut combined_frames: Vec<u8> = Vec::new();
        let mut new_headers: Vec<BlockHeader> = Vec::with_capacity(num_chunks);
        let mut running_prev_max = self.prev_max_ts;
        let mut running_seq = self.next_block_seq;

        for chunk in samples.chunks(cap) {
            let first_ts = chunk[0].ts;
            if let Some(prev_max) = running_prev_max {
                if first_ts.cmp_same_kind(prev_max)? != Ordering::Greater {
                    return Err(Error::NonMonotonicTimestamp {
                        prev: prev_max,
                        current: first_ts,
                    });
                }
            }

            let ts_slice: Vec<Timestamp> = chunk.iter().map(|s| s.ts).collect();
            let val_slice: Vec<u64> = chunk.iter().map(|s| s.value_bits).collect();

            let ts_bytes = encode_dod(ts_kind, &ts_slice)?;
            let val_bytes = encode_chimp128_with_workspace(&val_slice, &mut self.workspace)?;

            let ts_byte_len =
                u32::try_from(ts_bytes.len()).map_err(|_| Error::ResourceLimitExceeded {
                    limit: "MAX_BLOCK_PAYLOAD_BYTES",
                    actual: ts_bytes.len() as u64,
                    max: u64::from(self.file_header.max_block_payload_bytes),
                })?;
            let val_byte_len =
                u32::try_from(val_bytes.len()).map_err(|_| Error::ResourceLimitExceeded {
                    limit: "MAX_BLOCK_PAYLOAD_BYTES",
                    actual: val_bytes.len() as u64,
                    max: u64::from(self.file_header.max_block_payload_bytes),
                })?;
            let payload_len =
                ts_byte_len
                    .checked_add(val_byte_len)
                    .ok_or(Error::ResourceLimitExceeded {
                        limit: "MAX_BLOCK_PAYLOAD_BYTES",
                        actual: (ts_bytes.len() as u64).saturating_add(val_bytes.len() as u64),
                        max: u64::from(self.file_header.max_block_payload_bytes),
                    })?;
            if payload_len > self.file_header.max_block_payload_bytes {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_BLOCK_PAYLOAD_BYTES",
                    actual: u64::from(payload_len),
                    max: u64::from(self.file_header.max_block_payload_bytes),
                });
            }

            let mut payload_hasher = Crc32cHasher::new();
            payload_hasher.update(&ts_bytes);
            payload_hasher.update(&val_bytes);
            let payload_crc32c = payload_hasher.finalize();

            let summary = compute_zone_map(&val_slice);
            let max_ts = ts_slice[ts_slice.len() - 1];

            let mut hdr = BlockHeader {
                block_seq: running_seq,
                count: chunk.len() as u32,
                block_flags: summary.block_flags,
                reserved: 0,
                min_ts: first_ts,
                max_ts,
                min_val_bits: summary.min_val_bits,
                max_val_bits: summary.max_val_bits,
                sum_bits: summary.sum_bits,
                ts_byte_len,
                val_byte_len,
                header_crc32c: 0,
                payload_crc32c,
            };
            let hdr_bytes = hdr.to_bytes();
            hdr.header_crc32c =
                u32::from_le_bytes([hdr_bytes[64], hdr_bytes[65], hdr_bytes[66], hdr_bytes[67]]);

            let mut block_hasher = Crc32cHasher::new();
            block_hasher.update(&hdr_bytes);
            block_hasher.update(&ts_bytes);
            block_hasher.update(&val_bytes);
            let block_crc32c = block_hasher.finalize();

            combined_frames.extend_from_slice(&hdr_bytes);
            combined_frames.extend_from_slice(&ts_bytes);
            combined_frames.extend_from_slice(&val_bytes);
            combined_frames.extend_from_slice(&COMMIT_MAGIC);
            combined_frames.extend_from_slice(&block_crc32c.to_le_bytes());

            running_prev_max = Some(max_ts);
            running_seq += 1;
            new_headers.push(hdr);
        }

        let projected_size = self
            .committed_offset
            .checked_add(combined_frames.len() as u64)
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_FILE_BYTES",
                actual: u64::MAX,
                max: MAX_FILE_BYTES,
            })?;
        if projected_size > MAX_FILE_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_FILE_BYTES",
                actual: projected_size,
                max: MAX_FILE_BYTES,
            });
        }

        if let Err(io_err) = self
            .sink
            .write_all(&combined_frames)
            .and_then(|()| self.sink.sync_all())
        {
            self.poisoned = true;
            let _ = self.sink.rollback_len(self.committed_offset);
            let _ = self.sink.sync_all();
            return Err(Error::Io(io_err));
        }

        self.committed_offset = projected_size;
        self.next_block_seq = running_seq;
        self.prev_max_ts = running_prev_max;
        Ok(new_headers)
    }

    /// Convenience wrapper over [`StoreWriter::append_bits`] converting `f64` via `f64::to_bits`.
    pub fn append_f64(&mut self, samples: &[(Timestamp, f64)]) -> Result<Vec<BlockHeader>, Error> {
        let bits: Vec<SampleBits> = samples
            .iter()
            .map(|&(ts, v)| SampleBits {
                ts,
                value_bits: v.to_bits(),
            })
            .collect();
        self.append_bits(&bits)
    }
}

struct IndexedBlock {
    entry: BlockDirectoryEntry,
    header_raw: [u8; BLOCK_HEADER_BYTES],
}

/// Single-file time-series store reader with zero-decode zone-map pruning and
/// fail-closed torn-tail refusal.
pub struct StoreReader<R: Read + Seek> {
    reader: R,
    file_header: FileHeader,
    file_len: u64,
    index: Vec<IndexedBlock>,
    headers: Vec<BlockHeader>,
    entries: Vec<BlockDirectoryEntry>,
    ts_index: TimestampIndex,
    workspace: SuffixIndexWorkspace,
}

impl<R: Read + Seek> StoreReader<R> {
    /// Opens a store reader, validating the 32-byte file header, every block header and
    /// `END1` commit footer magic, cross-block timestamp monotonicity, exact EOF alignment,
    /// and the final block's full `payload_crc32c` and `block_crc32c`.
    ///
    /// Never modifies or truncates the underlying reader.
    pub fn open(mut reader: R) -> Result<Self, Error> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len > MAX_FILE_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_FILE_BYTES",
                actual: file_len,
                max: MAX_FILE_BYTES,
            });
        }
        if file_len < FILE_HEADER_BYTES as u64 {
            return Err(Error::TruncatedHeader { file_len });
        }

        reader.seek(SeekFrom::Start(0))?;
        let mut fh_buf = [0u8; FILE_HEADER_BYTES];
        reader.read_exact(&mut fh_buf)?;
        let file_header = parse_file_header(&fh_buf)?;

        #[cfg(feature = "mutants")]
        let ignore_trailing =
            crate::mutants::is_active(crate::mutants::Mutant::D4IgnoreTrailingBytes);
        #[cfg(not(feature = "mutants"))]
        let ignore_trailing = false;

        let mut index: Vec<IndexedBlock> = Vec::new();
        let mut headers: Vec<BlockHeader> = Vec::new();
        let mut entries: Vec<BlockDirectoryEntry> = Vec::new();

        let mut offset: u64 = FILE_HEADER_BYTES as u64;
        let mut valid_blocks: u32 = 0;
        let mut prev_max_ts: Option<Timestamp> = None;

        while offset < file_len {
            if valid_blocks >= MAX_BLOCKS_PER_FILE {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_BLOCKS_PER_FILE",
                    actual: u64::from(valid_blocks) + 1,
                    max: u64::from(MAX_BLOCKS_PER_FILE),
                });
            }

            let remaining = file_len - offset;
            if remaining < BLOCK_HEADER_BYTES as u64 {
                if ignore_trailing {
                    break;
                }
                return Err(Error::TornTail {
                    valid_blocks,
                    committed_offset: offset,
                    file_len,
                });
            }

            reader.seek(SeekFrom::Start(offset))?;
            let mut hdr_buf = [0u8; BLOCK_HEADER_BYTES];
            reader.read_exact(&mut hdr_buf)?;

            let hdr = parse_block_header(&hdr_buf, &file_header)
                .map_err(|e| e.with_open_context(valid_blocks, offset))?;

            if hdr.block_seq != valid_blocks {
                return Err(Error::BlockSeqMismatch {
                    expected: valid_blocks,
                    actual: hdr.block_seq,
                    valid_blocks,
                    committed_offset: offset,
                });
            }

            if let Some(prev_max) = prev_max_ts {
                if hdr.min_ts.cmp_same_kind(prev_max)? != Ordering::Greater {
                    return Err(Error::NonMonotonicBlockTimestamp {
                        block_seq: hdr.block_seq,
                        prev_max_ts: prev_max,
                        min_ts: hdr.min_ts,
                        valid_blocks,
                        committed_offset: offset,
                    });
                }
            }

            let payload_len = u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);
            let frame_bytes = (BLOCK_HEADER_BYTES as u64)
                .checked_add(payload_len)
                .and_then(|v| v.checked_add(BLOCK_FOOTER_BYTES as u64));
            let frame_end = frame_bytes.and_then(|fb| offset.checked_add(fb));

            let (frame_bytes, frame_end) = match (frame_bytes, frame_end) {
                (Some(fb), Some(end)) if end <= file_len => (fb, end),
                _ => {
                    if ignore_trailing {
                        break;
                    }
                    return Err(Error::TornTail {
                        valid_blocks,
                        committed_offset: offset,
                        file_len,
                    });
                }
            };

            let footer_offset = offset + (BLOCK_HEADER_BYTES as u64) + payload_len;
            reader.seek(SeekFrom::Start(footer_offset))?;
            let mut footer_buf = [0u8; BLOCK_FOOTER_BYTES];
            reader.read_exact(&mut footer_buf)?;

            let found_footer_magic = [footer_buf[0], footer_buf[1], footer_buf[2], footer_buf[3]];
            if found_footer_magic != COMMIT_MAGIC {
                return Err(Error::InvalidFooterMagic {
                    block_seq: hdr.block_seq,
                    found: found_footer_magic,
                    valid_blocks,
                    committed_offset: offset,
                });
            }
            let block_crc32c =
                u32::from_le_bytes([footer_buf[4], footer_buf[5], footer_buf[6], footer_buf[7]]);

            let entry = BlockDirectoryEntry {
                header: hdr,
                file_offset: offset,
                frame_bytes,
                block_crc32c,
            };
            index.push(IndexedBlock {
                entry,
                header_raw: hdr_buf,
            });
            headers.push(hdr);
            entries.push(entry);

            prev_max_ts = Some(hdr.max_ts);
            offset = frame_end;
            valid_blocks += 1;
        }

        // Verify the final block's full payload_crc32c and block_crc32c on open.
        if let Some(last) = index.last() {
            let valid_before_last = valid_blocks - 1;
            let payload_len = (last.entry.header.ts_byte_len as usize)
                + (last.entry.header.val_byte_len as usize);
            let payload_offset = last.entry.file_offset + (BLOCK_HEADER_BYTES as u64);
            reader.seek(SeekFrom::Start(payload_offset))?;
            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload)?;

            let actual_payload_crc = crc32c(&payload);
            if actual_payload_crc != last.entry.header.payload_crc32c {
                return Err(Error::PayloadChecksumMismatch {
                    block_seq: last.entry.header.block_seq,
                    expected: last.entry.header.payload_crc32c,
                    actual: actual_payload_crc,
                    valid_blocks: valid_before_last,
                    committed_offset: last.entry.file_offset,
                });
            }

            let mut block_hasher = Crc32cHasher::new();
            block_hasher.update(&last.header_raw);
            block_hasher.update(&payload);
            let actual_block_crc = block_hasher.finalize();
            if actual_block_crc != last.entry.block_crc32c {
                return Err(Error::BlockChecksumMismatch {
                    block_seq: last.entry.header.block_seq,
                    expected: last.entry.block_crc32c,
                    actual: actual_block_crc,
                    valid_blocks: valid_before_last,
                    committed_offset: last.entry.file_offset,
                });
            }
        }

        let spans: Vec<TimestampSpan> = headers
            .iter()
            .map(|h| TimestampSpan {
                min_ts: h.min_ts,
                max_ts: h.max_ts,
                payload_bytes: u64::from(h.ts_byte_len) + u64::from(h.val_byte_len),
            })
            .collect();
        let ts_index = TimestampIndex::new(file_header.ts_kind, spans);

        Ok(Self {
            reader,
            file_header,
            file_len,
            index,
            headers,
            entries,
            ts_index,
            workspace: SuffixIndexWorkspace::new(),
        })
    }

    pub fn file_header(&self) -> &FileHeader {
        &self.file_header
    }

    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    pub fn blocks(&self) -> &[BlockHeader] {
        &self.headers
    }

    pub fn block_entries(&self) -> &[BlockDirectoryEntry] {
        &self.entries
    }

    pub fn reader(&self) -> &R {
        &self.reader
    }

    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Executes an inclusive `[start, end]` range query using exact O(log B) zone-map pruning.
    ///
    /// Pruned blocks are skipped completely without seeking, reading payload bytes, or
    /// invoking bit decoders.
    pub fn query_bits(
        &mut self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<(Vec<SampleBits>, QueryStats), Error> {
        let ts_kind = self.file_header.ts_kind;
        self.ts_index.validate_range(start, end)?;

        let mut results: Vec<SampleBits> = Vec::new();

        if any_zone_map_mutant_active() {
            let mut stats = QueryStats {
                blocks_total: self.index.len() as u32,
                blocks_scanned: 0,
                blocks_pruned: 0,
                payload_bytes_read: 0,
                payload_bytes_skipped: 0,
                samples_decoded: 0,
                samples_returned: 0,
            };

            for i in 0..self.index.len() {
                let hdr = self.index[i].entry.header;
                let payload_len = u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);

                if should_prune(ts_kind, hdr.min_ts, hdr.max_ts, start, end)? {
                    stats.blocks_pruned += 1;
                    stats.payload_bytes_skipped += payload_len;
                    continue;
                }

                let decoded = self.read_and_decode_block(i)?;
                stats.blocks_scanned += 1;
                stats.payload_bytes_read += payload_len;
                stats.samples_decoded += decoded.len() as u64;

                for sample in decoded {
                    if sample.ts.cmp_same_kind(start)? != Ordering::Less
                        && sample.ts.cmp_same_kind(end)? != Ordering::Greater
                    {
                        if results.len() >= MAX_QUERY_RESULT_SAMPLES {
                            return Err(Error::ResourceLimitExceeded {
                                limit: "MAX_QUERY_RESULT_SAMPLES",
                                actual: (results.len() as u64) + 1,
                                max: MAX_QUERY_RESULT_SAMPLES as u64,
                            });
                        }
                        results.push(sample);
                    }
                }
            }

            stats.samples_returned = results.len() as u64;
            return Ok((results, stats));
        }

        let plan = self.ts_index.plan_range(start, end)?;
        let mut stats = QueryStats {
            blocks_total: self.index.len() as u32,
            blocks_scanned: 0,
            blocks_pruned: plan.blocks_pruned,
            payload_bytes_read: 0,
            payload_bytes_skipped: plan.payload_bytes_skipped,
            samples_decoded: 0,
            samples_returned: 0,
        };

        for i in plan.lo..plan.hi {
            let hdr = self.index[i].entry.header;
            let payload_len = u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);

            let decoded = self.read_and_decode_block(i)?;
            stats.blocks_scanned += 1;
            stats.payload_bytes_read += payload_len;
            stats.samples_decoded += decoded.len() as u64;

            for sample in decoded {
                if sample.ts.cmp_same_kind(start)? != Ordering::Less
                    && sample.ts.cmp_same_kind(end)? != Ordering::Greater
                {
                    if results.len() >= MAX_QUERY_RESULT_SAMPLES {
                        return Err(Error::ResourceLimitExceeded {
                            limit: "MAX_QUERY_RESULT_SAMPLES",
                            actual: (results.len() as u64) + 1,
                            max: MAX_QUERY_RESULT_SAMPLES as u64,
                        });
                    }
                    results.push(sample);
                }
            }
        }

        stats.samples_returned = results.len() as u64;
        Ok((results, stats))
    }

    /// Returns a bounded-memory streaming cursor over all samples in `[start, end]`,
    /// decoding at most one block (`O(block_capacity)`) at a time.
    pub fn query_iter(
        &mut self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<StoreQueryIter<'_, R>, Error> {
        let plan = self.ts_index.plan_range(start, end)?;
        let stats = QueryStats {
            blocks_total: self.index.len() as u32,
            blocks_scanned: 0,
            blocks_pruned: plan.blocks_pruned,
            payload_bytes_read: 0,
            payload_bytes_skipped: plan.payload_bytes_skipped,
            samples_decoded: 0,
            samples_returned: 0,
        };
        Ok(StoreQueryIter {
            reader: self,
            start,
            end,
            next_block_idx: plan.lo,
            end_block_idx: plan.hi,
            current_samples: Vec::new(),
            current_pos: 0,
            stats,
            failed: false,
        })
    }

    /// Computes exact range min, max, sum, count, and flags over `[start, end]`.
    ///
    /// Interior blocks completely enclosed by `[start, end]` are folded directly from
    /// CRC-32C-protected `BLK1` zone-map headers without reading payloads; at most two
    /// boundary blocks are decoded.
    pub fn aggregate(&mut self, start: Timestamp, end: Timestamp) -> Result<RangeAggregate, Error> {
        let plan = self.ts_index.plan_range(start, end)?;
        let mut blocks_scanned: u32 = 0;
        let mut blocks_metadata_only: u32 = 0;
        let mut payload_bytes_read: u64 = 0;
        let mut payload_bytes_skipped: u64 = plan.payload_bytes_skipped;
        let mut segments: Vec<ZoneMapSegment> = Vec::with_capacity(plan.hi - plan.lo);

        for i in plan.lo..plan.hi {
            let hdr = self.index[i].entry.header;
            let payload_len = u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);

            let fully_enclosed = hdr.min_ts.cmp_same_kind(start)? != Ordering::Less
                && hdr.max_ts.cmp_same_kind(end)? != Ordering::Greater;
            if fully_enclosed {
                blocks_metadata_only += 1;
                payload_bytes_skipped += payload_len;
                segments.push(ZoneMapSegment {
                    count: u64::from(hdr.count),
                    block_flags: hdr.block_flags,
                    min_val_bits: hdr.min_val_bits,
                    max_val_bits: hdr.max_val_bits,
                    sum_bits: hdr.sum_bits,
                });
            } else {
                let decoded = self.read_and_decode_block(i)?;
                blocks_scanned += 1;
                payload_bytes_read += payload_len;

                let mut filtered_vals = Vec::new();
                for sample in decoded {
                    if sample.ts.cmp_same_kind(start)? != Ordering::Less
                        && sample.ts.cmp_same_kind(end)? != Ordering::Greater
                    {
                        filtered_vals.push(sample.value_bits);
                    }
                }
                if !filtered_vals.is_empty() {
                    let summary = compute_zone_map(&filtered_vals);
                    segments.push(ZoneMapSegment {
                        count: filtered_vals.len() as u64,
                        block_flags: summary.block_flags,
                        min_val_bits: summary.min_val_bits,
                        max_val_bits: summary.max_val_bits,
                        sum_bits: summary.sum_bits,
                    });
                }
            }
        }

        Ok(fold_zone_map_aggregate(
            &segments,
            self.index.len() as u32,
            blocks_scanned,
            plan.blocks_pruned,
            blocks_metadata_only,
            payload_bytes_read,
            payload_bytes_skipped,
        ))
    }

    /// Convenience wrapper over [`StoreReader::query_bits`] converting raw bits via `f64::from_bits`.
    pub fn query_f64(
        &mut self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<(Vec<(Timestamp, f64)>, QueryStats), Error> {
        let (bits, stats) = self.query_bits(start, end)?;
        let floats = bits
            .into_iter()
            .map(|s| (s.ts, f64::from_bits(s.value_bits)))
            .collect();
        Ok((floats, stats))
    }

    /// Audits every block in the store: checks `payload_crc32c`, footer `END1` magic and
    /// `block_crc32c`, decodes all timestamps and values canonically, and confirms every
    /// recomputed zone-map field matches the stored header byte-for-byte.
    pub fn verify_all(&mut self) -> Result<VerifyReport, Error> {
        let mut samples_verified: u64 = 0;
        let mut payload_bytes_verified: u64 = 0;

        for i in 0..self.index.len() {
            let hdr = self.index[i].entry.header;
            let decoded = self.read_and_decode_block(i)?;
            samples_verified += decoded.len() as u64;
            payload_bytes_verified += u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);
        }

        Ok(VerifyReport {
            file_bytes: self.file_len,
            blocks_verified: self.index.len() as u32,
            samples_verified,
            payload_bytes_verified,
        })
    }

    fn read_and_decode_block(&mut self, idx: usize) -> Result<Vec<SampleBits>, Error> {
        let blk = &self.index[idx];
        let hdr = blk.entry.header;
        let file_offset = blk.entry.file_offset;
        let header_raw = blk.header_raw;
        let ts_len = hdr.ts_byte_len as usize;
        let val_len = hdr.val_byte_len as usize;
        let payload_len = ts_len + val_len;
        let read_len = payload_len + BLOCK_FOOTER_BYTES;
        let payload_offset = file_offset + (BLOCK_HEADER_BYTES as u64);

        self.reader.seek(SeekFrom::Start(payload_offset))?;
        let mut buf = vec![0u8; read_len];
        self.reader.read_exact(&mut buf)?;

        let payload = &buf[0..payload_len];
        let footer = &buf[payload_len..read_len];

        let actual_payload_crc = crc32c(payload);
        if actual_payload_crc != hdr.payload_crc32c {
            return Err(Error::PayloadChecksumMismatch {
                block_seq: hdr.block_seq,
                expected: hdr.payload_crc32c,
                actual: actual_payload_crc,
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }

        let found_footer_magic = [footer[0], footer[1], footer[2], footer[3]];
        if found_footer_magic != COMMIT_MAGIC {
            return Err(Error::InvalidFooterMagic {
                block_seq: hdr.block_seq,
                found: found_footer_magic,
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }
        let stored_block_crc = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
        let mut block_hasher = Crc32cHasher::new();
        block_hasher.update(&header_raw);
        block_hasher.update(payload);
        let actual_block_crc = block_hasher.finalize();
        if actual_block_crc != stored_block_crc {
            return Err(Error::BlockChecksumMismatch {
                block_seq: hdr.block_seq,
                expected: stored_block_crc,
                actual: actual_block_crc,
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }

        let ts_slice = &payload[0..ts_len];
        let val_slice = &payload[ts_len..payload_len];

        let timestamps = decode_dod(self.file_header.ts_kind, ts_slice, hdr.count)?;
        let values = decode_chimp128_with_workspace(val_slice, hdr.count, &mut self.workspace)?;

        // Verify decoded endpoints and recomputed zone-map match the stored block header.
        if timestamps[0] != hdr.min_ts {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "min_ts",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }
        if timestamps[timestamps.len() - 1] != hdr.max_ts {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "max_ts",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }

        let summary = compute_zone_map(&values);
        if summary.block_flags != hdr.block_flags {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "block_flags",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }
        if summary.min_val_bits != hdr.min_val_bits {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "min_val_bits",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }
        if summary.max_val_bits != hdr.max_val_bits {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "max_val_bits",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }
        if summary.sum_bits != hdr.sum_bits {
            return Err(Error::ZoneMapMismatch {
                block_seq: hdr.block_seq,
                field: "sum_bits",
                valid_blocks: hdr.block_seq,
                committed_offset: file_offset,
            });
        }

        let mut samples = Vec::with_capacity(hdr.count as usize);
        for (ts, value_bits) in timestamps.into_iter().zip(values) {
            samples.push(SampleBits { ts, value_bits });
        }
        Ok(samples)
    }
}

/// Bounded-memory streaming iterator returned by [`StoreReader::query_iter`].
pub struct StoreQueryIter<'a, R: Read + Seek> {
    reader: &'a mut StoreReader<R>,
    start: Timestamp,
    end: Timestamp,
    next_block_idx: usize,
    end_block_idx: usize,
    current_samples: Vec<SampleBits>,
    current_pos: usize,
    stats: QueryStats,
    failed: bool,
}

impl<R: Read + Seek> StoreQueryIter<'_, R> {
    pub fn stats(&self) -> QueryStats {
        self.stats
    }
}

impl<R: Read + Seek> Iterator for StoreQueryIter<'_, R> {
    type Item = Result<SampleBits, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            while self.current_pos < self.current_samples.len() {
                let sample = self.current_samples[self.current_pos];
                self.current_pos += 1;
                let ge_start = match sample.ts.cmp_same_kind(self.start) {
                    Ok(ord) => ord != Ordering::Less,
                    Err(e) => {
                        self.failed = true;
                        return Some(Err(e));
                    }
                };
                let le_end = match sample.ts.cmp_same_kind(self.end) {
                    Ok(ord) => ord != Ordering::Greater,
                    Err(e) => {
                        self.failed = true;
                        return Some(Err(e));
                    }
                };
                if ge_start && le_end {
                    self.stats.samples_returned += 1;
                    return Some(Ok(sample));
                }
            }

            if self.next_block_idx >= self.end_block_idx {
                return None;
            }
            let idx = self.next_block_idx;
            self.next_block_idx += 1;
            let hdr = self.reader.index[idx].entry.header;
            let payload_len = u64::from(hdr.ts_byte_len) + u64::from(hdr.val_byte_len);

            match self.reader.read_and_decode_block(idx) {
                Ok(decoded) => {
                    self.stats.blocks_scanned += 1;
                    self.stats.payload_bytes_read += payload_len;
                    self.stats.samples_decoded += decoded.len() as u64;
                    self.current_samples = decoded;
                    self.current_pos = 0;
                }
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

fn any_zone_map_mutant_active() -> bool {
    #[cfg(feature = "mutants")]
    {
        crate::mutants::is_active(crate::mutants::Mutant::D2ZoneMapOffByOne)
            || crate::mutants::is_active(crate::mutants::Mutant::D3FakePruning)
            || crate::mutants::is_active(crate::mutants::Mutant::D7WrongSignednessZoneMap)
    }
    #[cfg(not(feature = "mutants"))]
    {
        false
    }
}

fn should_prune(
    ts_kind: TsKind,
    min_ts: Timestamp,
    max_ts: Timestamp,
    start: Timestamp,
    end: Timestamp,
) -> Result<bool, Error> {
    #[cfg(feature = "mutants")]
    {
        if crate::mutants::is_active(crate::mutants::Mutant::D3FakePruning) {
            return Ok(false);
        }
        if crate::mutants::is_active(crate::mutants::Mutant::D2ZoneMapOffByOne) {
            return Ok(max_ts.cmp_same_kind(start)? != Ordering::Greater
                || min_ts.cmp_same_kind(end)? != Ordering::Less);
        }
        if crate::mutants::is_active(crate::mutants::Mutant::D7WrongSignednessZoneMap) {
            return Ok(match ts_kind {
                TsKind::I64 => {
                    max_ts.to_raw_bits() < start.to_raw_bits()
                        || min_ts.to_raw_bits() > end.to_raw_bits()
                }
                TsKind::U64 => {
                    (max_ts.to_raw_bits() as i64) < (start.to_raw_bits() as i64)
                        || (min_ts.to_raw_bits() as i64) > (end.to_raw_bits() as i64)
                }
            });
        }
    }
    let _ = ts_kind;
    Ok(max_ts.cmp_same_kind(start)? == Ordering::Less
        || min_ts.cmp_same_kind(end)? == Ordering::Greater)
}
