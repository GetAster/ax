//! Checksummed, append-only output frames with stable sequence cursors.

use crate::contract::{
    MAX_PAGE_BYTES, OUTPUT_CHUNK_OVERHEAD_BYTES, OutputChunkV1, OutputPageV1, OutputStreamV1,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAGIC: [u8; 4] = *b"AXO1";
/// Maximum number of captured bytes in one spool frame.
pub const MAX_FRAME_BYTES: usize = 4096;
const HEADER_BYTES: usize = 4 + 4 + 8 + 1 + 32;

/// Durable, bounded sequence of stdout and stderr output frames.
pub struct Spool {
    file: File,
    /// Byte offset of each retained frame. Index 0 is `first_sequence`.
    offsets: Vec<u64>,
    /// Payload bytes of each retained frame, parallel to `offsets`.
    lengths: Vec<u32>,
    /// The oldest sequence still retained. Cursors below it were evicted.
    first_sequence: u64,
    next_sequence: u64,
    payload_bytes: u64,
    max_payload_bytes: u64,
    truncated: bool,
    /// A compaction error left its marker (and possibly a torn destination)
    /// in the file. An append behind the marker would hide it from the
    /// reopen roll-forward and make every later open fail, so appends refuse
    /// until the handle is reopened.
    poisoned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Cursor and truncation state after appending captured bytes.
pub struct AppendResult {
    /// Next sequence number after the frames accounted for by this append.
    pub next_sequence: u64,
    /// Whether the output accumulated so far is incomplete.
    pub truncated: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_frame(file: &mut File) -> io::Result<Option<OutputChunkV1>> {
    let mut header = [0u8; HEADER_BYTES];
    let read = file.read(&mut header[..1])?;
    if read == 0 {
        return Ok(None);
    }
    file.read_exact(&mut header[1..])?;
    if header[..4] != MAGIC {
        return Err(invalid("invalid output frame magic"));
    }
    let len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(invalid("oversized output frame"));
    }
    let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let stream = match header[16] {
        0 => OutputStreamV1::Stdout,
        1 => OutputStreamV1::Stderr,
        _ => return Err(invalid("invalid output stream")),
    };
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    let mut hashed = Vec::with_capacity(13 + bytes.len());
    hashed.extend_from_slice(&header[4..17]);
    hashed.extend_from_slice(&bytes);
    if blake3::hash(&hashed).as_bytes() != &header[17..49] {
        return Err(invalid("output frame checksum mismatch"));
    }
    Ok(Some(OutputChunkV1 {
        sequence,
        stream,
        bytes,
    }))
}

/// Encode one frame as a single contiguous buffer. Compaction writes whole
/// frames with one write so an interrupted rewrite leaves frame boundaries, not
/// a header separated from its payload.
fn frame_bytes(chunk: &OutputChunkV1) -> io::Result<Vec<u8>> {
    let len = u32::try_from(chunk.bytes.len()).map_err(|_| invalid("frame too large"))?;
    let mut bytes = vec![0u8; HEADER_BYTES + chunk.bytes.len()];
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4..8].copy_from_slice(&len.to_le_bytes());
    bytes[8..16].copy_from_slice(&chunk.sequence.to_le_bytes());
    bytes[16] = match chunk.stream {
        OutputStreamV1::Stdout => 0,
        OutputStreamV1::Stderr => 1,
    };
    let mut hashed = Vec::with_capacity(13 + chunk.bytes.len());
    hashed.extend_from_slice(&bytes[4..17]);
    hashed.extend_from_slice(&chunk.bytes);
    bytes[17..49].copy_from_slice(blake3::hash(&hashed).as_bytes());
    bytes[HEADER_BYTES..].copy_from_slice(&chunk.bytes);
    Ok(bytes)
}

fn write_frame(file: &mut File, chunk: &OutputChunkV1) -> io::Result<()> {
    file.write_all(&frame_bytes(chunk)?)
}

/// Marker magic, deliberately different from a frame's. A marker is shorter
/// than a frame header, so a scan that reaches one meets the end of the file
/// instead of parsing compaction journal as output.
const MARKER_MAGIC: [u8; 4] = *b"AXC1";
/// Magic, the source offset of the old copies, and a checksum over that offset
/// so a torn marker write is rejected instead of trusted.
const MARKER_BYTES: usize = 4 + 8 + 32;

/// The marker written and synced before an in-place compaction overwrites
/// anything: it records where the intact old copies start, so an interrupted
/// rewrite can be rolled back from them.
fn marker_bytes(source: u64) -> [u8; MARKER_BYTES] {
    let mut bytes = [0u8; MARKER_BYTES];
    bytes[..4].copy_from_slice(&MARKER_MAGIC);
    bytes[4..12].copy_from_slice(&source.to_le_bytes());
    let checksum = blake3::hash(&bytes[4..12]);
    bytes[12..].copy_from_slice(checksum.as_bytes());
    bytes
}

/// The source offset of an intact compaction marker at the end of `file`.
fn read_marker(file: &mut File, len: u64) -> io::Result<Option<u64>> {
    if len < MARKER_BYTES as u64 {
        return Ok(None);
    }
    let resume = file.stream_position()?;
    file.seek(SeekFrom::Start(len - MARKER_BYTES as u64))?;
    let mut bytes = [0u8; MARKER_BYTES];
    let read = file.read_exact(&mut bytes);
    file.seek(SeekFrom::Start(resume))?;
    match read {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    if bytes[..4] != MARKER_MAGIC || blake3::hash(&bytes[4..12]).as_bytes() != &bytes[12..] {
        return Ok(None);
    }
    Ok(Some(u64::from_le_bytes(bytes[4..12].try_into().unwrap())))
}

/// Copy the frames at `offsets` to the front of the file, returning the end of
/// the rewritten region.
///
/// The destination never overtakes a source: a caller only compacts when the
/// evicted prefix can hold the retained frames, so a torn copy leaves the old
/// copies intact behind it.
fn rewrite(file: &mut File, offsets: &[u64], first_sequence: u64) -> io::Result<u64> {
    let mut destination = 0u64;
    for (index, source) in offsets.iter().copied().enumerate() {
        file.seek(SeekFrom::Start(source))?;
        let frame = read_frame(file)?.ok_or_else(|| invalid("retained output frame missing"))?;
        if frame.sequence != first_sequence + index as u64 {
            return Err(invalid("output sequence mismatch"));
        }
        let encoded = frame_bytes(&frame)?;
        file.seek(SeekFrom::Start(destination))?;
        file.write_all(&encoded)?;
        destination += encoded.len() as u64;
    }
    Ok(destination)
}

/// Complete a compaction an interrupted process left before its truncate.
///
/// The marker is synced before the first overwrite, so the old copies of the
/// retained frames at the recorded source are intact: whichever byte the
/// rewrite stopped on, the next open rewrites from those copies, makes them
/// durable, and only then cuts the old region and the marker away.
fn recover_compaction(file: &mut File) -> io::Result<()> {
    let len = file.metadata()?.len();
    let Some(source) = read_marker(file, len)? else {
        return Ok(());
    };
    file.seek(SeekFrom::Start(source))?;
    let scanned = scan_frames(file)?;
    if scanned.offsets.is_empty() {
        return Err(invalid("compaction marker without retained output"));
    }
    let destination: u64 = scanned
        .lengths
        .iter()
        .map(|length| HEADER_BYTES as u64 + *length as u64)
        .sum();
    if destination > source {
        return Err(invalid("compaction rewrite overlaps its source"));
    }
    rewrite(file, &scanned.offsets, scanned.first_sequence)?;
    file.sync_data()?;
    file.set_len(destination)?;
    file.seek(SeekFrom::Start(0))?;
    file.sync_data()?;
    Ok(())
}

/// The retained frames of a spool file, discovered by one sequential scan.
struct ScannedFrames {
    offsets: Vec<u64>,
    lengths: Vec<u32>,
    first_sequence: u64,
    next_sequence: u64,
    payload_bytes: u64,
    /// Position after the last complete frame; a torn tail ends the scan here.
    end: u64,
}

/// Index the complete frames of `file` from its current position.
///
/// A frame whose sequence is below the expected cursor is a remnant of an
/// interrupted in-place compaction: the destination region is rewritten before
/// the (untouched) source region is cut away, so the surviving sequence run
/// appears again after the remnants. Skipping the older frames recovers the
/// retained window; a *newer* sequence is a real gap and stays an error.
fn scan_frames(file: &mut File) -> io::Result<ScannedFrames> {
    let mut scanned = ScannedFrames {
        offsets: Vec::new(),
        lengths: Vec::new(),
        first_sequence: 0,
        next_sequence: 0,
        payload_bytes: 0,
        end: file.stream_position()?,
    };
    let mut started = false;
    loop {
        let offset = file.stream_position()?;
        let frame = match read_frame(file) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        };
        if !started {
            started = true;
            scanned.first_sequence = frame.sequence;
            scanned.next_sequence = frame.sequence;
        } else if frame.sequence < scanned.next_sequence {
            scanned.end = file.stream_position()?;
            continue;
        }
        if frame.sequence != scanned.next_sequence {
            return Err(invalid("output sequence mismatch"));
        }
        scanned.offsets.push(offset);
        scanned.lengths.push(frame.bytes.len() as u32);
        scanned.payload_bytes += frame.bytes.len() as u64;
        scanned.next_sequence += 1;
        scanned.end = file.stream_position()?;
    }
    Ok(scanned)
}

impl Spool {
    /// Adopt an already-open output file, as the Windows supervisor does after
    /// creating it with its private ACL. Complete frames are retained and the
    /// cursor continues after them; a torn tail is removed, because it was
    /// never published.
    ///
    /// The caller must [`Spool::sync`] before publishing the cursor this spool
    /// returns. Appends are buffered in the file but are not durable until that
    /// call, so a crash cannot leave a published cursor beyond what reached
    /// durable storage.
    pub fn from_file(mut file: File, max_payload_bytes: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(0))?;
        recover_compaction(&mut file)?;
        let scanned = scan_frames(&mut file)?;
        file.set_len(scanned.end)?;
        file.seek(SeekFrom::End(0))?;
        let mut spool = Self {
            file,
            offsets: scanned.offsets,
            lengths: scanned.lengths,
            first_sequence: scanned.first_sequence,
            next_sequence: scanned.next_sequence,
            payload_bytes: scanned.payload_bytes,
            max_payload_bytes,
            truncated: scanned.first_sequence > 0,
            poisoned: false,
        };
        spool.evict()?;
        Ok(spool)
    }

    /// Reopen with the cursor last durably committed in job state. Any complete
    /// or torn frames after that cursor were never published and are removed.
    ///
    /// The window slides: the file may no longer contain frames from sequence
    /// zero. A committed cursor at or above the retained head keeps that head's
    /// output; a cursor below it means frames were evicted before they were
    /// published, so the retained window survives and the loss is reported by
    /// [`Spool::truncated`].
    pub fn open(path: &Path, committed_cursor: u64, max_payload_bytes: u64) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        recover_compaction(&mut file)?;
        file.seek(SeekFrom::Start(0))?;
        let scanned = scan_frames(&mut file)?;
        let mut truncated = false;
        let (offsets, lengths, first_sequence, next_sequence, payload_bytes, end) =
            if scanned.offsets.is_empty() {
                if committed_cursor > 0 {
                    return Err(invalid("committed cursor has missing output frame"));
                }
                (Vec::new(), Vec::new(), 0, 0, 0, scanned.end)
            } else if committed_cursor < scanned.first_sequence {
                // Frames evicted in the same drain batch as an unpublished
                // append: keep the retained tail and publish the loss.
                truncated = true;
                (
                    scanned.offsets,
                    scanned.lengths,
                    scanned.first_sequence,
                    scanned.next_sequence,
                    scanned.payload_bytes,
                    scanned.end,
                )
            } else {
                let keep = committed_cursor.saturating_sub(scanned.first_sequence) as usize;
                if keep > scanned.offsets.len() {
                    return Err(invalid("committed cursor has missing output frame"));
                }
                // A file whose first frame is not sequence zero has already
                // dropped output. The batch that evicted it may have crashed
                // before publishing its truncation flag, so the file reports
                // the loss itself.
                truncated = scanned.first_sequence > 0;
                let end = scanned.offsets.get(keep).copied().unwrap_or(scanned.end);
                let payload_bytes = scanned.lengths[..keep].iter().map(|&n| n as u64).sum();
                (
                    scanned.offsets[..keep].to_vec(),
                    scanned.lengths[..keep].to_vec(),
                    scanned.first_sequence,
                    committed_cursor,
                    payload_bytes,
                    end,
                )
            };
        file.set_len(end)?;
        file.seek(SeekFrom::End(0))?;
        let mut spool = Self {
            file,
            offsets,
            lengths,
            first_sequence,
            next_sequence,
            payload_bytes,
            max_payload_bytes,
            truncated,
            poisoned: false,
        };
        spool.evict()?;
        Ok(spool)
    }

    /// Drop the oldest frames until the retained payload fits the cap, then
    /// compact the file when the evicted prefix is worth reclaiming.
    fn evict(&mut self) -> io::Result<()> {
        if self.payload_bytes <= self.max_payload_bytes {
            return Ok(());
        }
        let mut evicted = 0usize;
        let mut freed = 0u64;
        while self.payload_bytes - freed > self.max_payload_bytes && evicted < self.offsets.len() {
            freed += self.lengths[evicted] as u64;
            evicted += 1;
        }
        if evicted == 0 {
            return Ok(());
        }
        self.offsets.drain(..evicted);
        self.lengths.drain(..evicted);
        self.first_sequence += evicted as u64;
        self.payload_bytes -= freed;
        self.truncated = true;
        self.compact()
    }

    /// Rewrite the retained frames at the start of the file once the evicted
    /// prefix is at least as large as what remains. The destination then lies
    /// entirely inside the evicted prefix, so a concurrent [`SpoolReader`] that
    /// holds offsets into the retained region never reads overwritten frames;
    /// it detects the moved head by the changed first-frame sequence.
    ///
    /// The old copies are the roll-back source for [`recover_compaction`], so
    /// the marker that records them is synced before the first overwrite and
    /// the rewritten copies are synced before the old ones are cut away: a
    /// power loss at any point leaves either the old copies or durable new
    /// ones under a published cursor.
    /// Compact the file, poisoning the handle on any error: the marker may
    /// still be in place, and an append behind it would hide it from the
    /// reopen roll-forward.
    fn compact(&mut self) -> io::Result<()> {
        let outcome = self.compact_impl();
        if outcome.is_err() {
            self.poisoned = true;
        }
        outcome
    }

    fn compact_impl(&mut self) -> io::Result<()> {
        let Some(&first) = self.offsets.first() else {
            // A zero-sized window: the file holds no retained output.
            self.file.set_len(0)?;
            self.file.seek(SeekFrom::Start(0))?;
            return Ok(());
        };
        let end = self.file.metadata()?.len();
        if first < end - first {
            return Ok(());
        }
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&marker_bytes(first))?;
        self.file.sync_data()?;
        let destination = rewrite(&mut self.file, &self.offsets, self.first_sequence)?;
        self.file.sync_data()?;
        self.file.set_len(destination)?;
        self.file.seek(SeekFrom::End(0))?;
        self.file.sync_data()?;
        let mut position = 0u64;
        for (offset, &length) in self.offsets.iter_mut().zip(&self.lengths) {
            *offset = position;
            position += HEADER_BYTES as u64 + length as u64;
        }
        Ok(())
    }

    /// Append captured bytes from one stream, splitting them into bounded frames.
    pub fn append(&mut self, stream: OutputStreamV1, bytes: &[u8]) -> io::Result<AppendResult> {
        if self.poisoned {
            return Err(invalid(
                "spool compaction failed; refusing appends until reopen",
            ));
        }
        // The window keeps the newest bytes. An append larger than the whole
        // cap therefore keeps its tail: the end of a long build is where its
        // error is.
        let cap = usize::try_from(self.max_payload_bytes).unwrap_or(usize::MAX);
        let dropped = bytes.len().saturating_sub(cap);
        let bytes = &bytes[dropped..];
        self.truncated |= dropped > 0;
        // A concurrent output page may have moved this file handle to any
        // retained cursor. Appends must never overwrite previously committed
        // frames.
        self.file.seek(SeekFrom::End(0))?;
        for part in bytes.chunks(MAX_FRAME_BYTES) {
            let chunk = OutputChunkV1 {
                sequence: self.next_sequence,
                stream,
                bytes: part.to_vec(),
            };
            let offset = self.file.stream_position()?;
            write_frame(&mut self.file, &chunk)?;
            self.offsets.push(offset);
            self.lengths.push(part.len() as u32);
            self.next_sequence += 1;
            self.payload_bytes += part.len() as u64;
        }
        self.evict()?;
        Ok(AppendResult {
            next_sequence: self.next_sequence,
            truncated: self.truncated,
        })
    }

    /// Adopt the durable truncation flag. It is OR'd with what this spool
    /// already knows, so reopening below the retained head cannot be cleared by
    /// a store that never observed the loss.
    pub fn restore_truncated(&mut self, truncated: bool) {
        self.truncated |= truncated;
    }

    /// The cursor the next append will assign. This is the value a caller
    /// publishes only after [`Spool::sync`].
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// The oldest sequence still retained. A cursor below it refers to output
    /// the sliding window has already evicted.
    pub fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    /// Whether the payload cap has dropped output.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Make every appended frame durable. Batching this call per drained batch
    /// (one metadata publish) costs one flush per batch instead of one per
    /// pipe read; publishing the cursor before this returns would claim bytes
    /// a crash could lose.
    pub fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()
    }

    /// Page the spool from a cursor under the requested byte budget.
    pub fn page(&mut self, cursor: u64, max_bytes: u32, eof: bool) -> io::Result<OutputPageV1> {
        if !(MAX_FRAME_BYTES as u32..=MAX_PAGE_BYTES).contains(&max_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output page size outside v1 bounds",
            ));
        }
        if cursor > self.next_sequence {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "future output cursor",
            ));
        }
        // A cursor whose frames were evicted clamps to the retained head; the
        // page's `truncated` flag says the earlier output is gone.
        let start = cursor.max(self.first_sequence);
        let index = (start - self.first_sequence) as usize;
        let offset = match self.offsets.get(index) {
            Some(offset) => *offset,
            None => self.file.metadata()?.len(),
        };
        self.file.seek(SeekFrom::Start(offset))?;
        let mut expected = start;
        let mut chunks = Vec::new();
        let mut total = 0usize;
        while expected < self.next_sequence {
            let offset = self.file.stream_position()?;
            let frame =
                read_frame(&mut self.file)?.ok_or_else(|| invalid("committed frame missing"))?;
            if frame.sequence != expected {
                return Err(invalid("output sequence mismatch"));
            }
            // Charging each chunk's encoding overhead bounds the encoded page;
            // the first chunk always fits so a reader always progresses.
            let cost = frame.bytes.len() + OUTPUT_CHUNK_OVERHEAD_BYTES;
            if !chunks.is_empty() && total + cost > max_bytes as usize {
                self.file.seek(SeekFrom::Start(offset))?;
                break;
            }
            total += cost;
            expected += 1;
            chunks.push(frame);
        }
        Ok(OutputPageV1 {
            chunks,
            next_cursor: expected,
            truncated: self.truncated,
            eof: eof && expected == self.next_sequence,
        })
    }
}

/// Read-only view of an append-only spool written by another process.
///
/// The Windows daemon serves output pages from a file the supervisor is still
/// appending to, so it cannot use [`Spool`] (which owns recovery and
/// truncation). This reader scans each frame once, remembers its byte offset,
/// and serves later pages from the remembered index; a concurrent torn tail is
/// left unpublished until the writer completes it.
///
/// The writer evicts whole frames from the front of its retention window but
/// leaves them in the file until a later compaction makes the rewrite cheap;
/// a read-only handle never sees the writer's first retained sequence. The
/// reader therefore replays the same byte cap over the frames it scans, so
/// `page` clamps a dropped cursor to the window the writer actually retains
/// instead of publishing output the retention policy already dropped.
pub struct SpoolReader {
    file: File,
    offsets: Vec<u64>,
    /// Payload bytes of each retained frame, parallel to `offsets`.
    lengths: Vec<u32>,
    /// The oldest sequence still published. Frames below it were evicted by
    /// the writer's retention window, and [`SpoolReader::evict`] drops their
    /// remembered offsets.
    first_sequence: u64,
    next_sequence: u64,
    /// Payload bytes of the published frames.
    payload_bytes: u64,
    /// The writer's retention cap; the reader publishes the same newest-bytes
    /// window.
    max_payload_bytes: u64,
    /// The sequence of the frame at offset zero of the current scan. The
    /// compaction check compares the file's front frame against this, never
    /// against the published head, which eviction moves independently.
    scan_sequence: u64,
    scanned_len: u64,
    started: bool,
    /// The marker era the current offsets were scanned from: the recorded
    /// source of the compaction marker this reader last saw. Marker-era
    /// offsets describe the pre-truncate file, so the refresh that first
    /// finds no marker forces a full reset — the front-frame sequence check
    /// cannot detect the transition, because the rewritten front carries the
    /// same sequence the marker scan recorded.
    marker_source: Option<u64>,
}

impl SpoolReader {
    /// Adopt an already-open read handle. The caller owns the platform's
    /// private-file admission; this type only parses frames. `max_payload_bytes`
    /// must be the cap the writer was given, so both sides evict the same
    /// window.
    pub fn open(mut file: File, max_payload_bytes: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(0))?;
        let mut reader = Self {
            file,
            offsets: Vec::new(),
            lengths: Vec::new(),
            first_sequence: 0,
            next_sequence: 0,
            payload_bytes: 0,
            max_payload_bytes,
            scan_sequence: 0,
            scanned_len: 0,
            started: false,
            marker_source: None,
        };
        reader.refresh()?;
        Ok(reader)
    }

    /// Scan frames appended since the last call. A frame is published only
    /// once its header, payload and checksum are all present.
    pub fn refresh(&mut self) -> io::Result<()> {
        let len = self.file.metadata()?.len();
        // At most one marker re-base per refresh: the legitimate race — the
        // marker appears after the refresh began — needs exactly one, and an
        // unreadable frame at the recorded source must surface as an error
        // instead of re-basing onto the same marker forever.
        let mut rebased = false;
        if let Some(source) = read_marker(&mut self.file, len)? {
            // The writer is mid-compaction: the marker is durable, the
            // rewritten destination may be torn, and the intact old copies at
            // the recorded source hold the retained frames. Publish from
            // those copies read-only until the truncate settles, and never
            // parse the torn front while the marker exists.
            self.marker_source = Some(source);
            self.reset(source);
        } else if self.marker_source.take().is_some() {
            // The compaction completed and cut the marker away (or the file
            // was replaced): marker-era offsets describe the pre-truncate
            // file, and the front-frame check cannot detect the transition
            // because the rewritten front carries the same sequence the
            // marker scan recorded. A file that has since regrown past the
            // marker-era length would otherwise leave the reader seeking
            // into the middle of the new frames.
            self.reset(0);
        } else {
            // Compaction moves the retained head to the start of the file and
            // cuts the old copies away; remembered offsets no longer describe
            // it. The first frame's sequence changes exactly when that
            // happens.
            let moved = self.started && self.front_sequence()? != Some(self.scan_sequence);
            if len < self.scanned_len || moved {
                // The file was truncated, replaced or compacted; the remembered
                // offsets describe bytes that moved or no longer exist.
                self.reset(0);
            }
        }
        self.file.seek(SeekFrom::Start(self.scanned_len))?;
        loop {
            let offset = self.file.stream_position()?;
            let frame = match read_frame(&mut self.file) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // The writer is mid-frame. Its bytes are not published yet;
                // retry from the same offset on the next refresh.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(error) => {
                    if rebased {
                        return Err(error);
                    }
                    match read_marker(&mut self.file, len)? {
                        // The marker appeared after this refresh began: the torn
                        // frame is the writer's half-rewritten destination, not
                        // corruption. Publish the intact old copies instead.
                        Some(source) => {
                            rebased = true;
                            self.marker_source = Some(source);
                            self.reset(source);
                            self.file.seek(SeekFrom::Start(source))?;
                            continue;
                        }
                        None => return Err(error),
                    }
                }
            };
            if !self.started {
                self.started = true;
                self.first_sequence = frame.sequence;
                self.next_sequence = frame.sequence;
                self.scan_sequence = frame.sequence;
            } else if frame.sequence < self.next_sequence {
                // Remnant of an interrupted compaction; its surviving copy
                // follows in the rewritten region.
                self.scanned_len = self.file.stream_position()?;
                continue;
            }
            if frame.sequence != self.next_sequence {
                return Err(invalid("output sequence mismatch"));
            }
            self.offsets.push(offset);
            self.lengths.push(frame.bytes.len() as u32);
            self.payload_bytes += frame.bytes.len() as u64;
            self.next_sequence += 1;
            self.scanned_len = self.file.stream_position()?;
        }
        // The writer drops whole frames from the front of its window but
        // leaves them in the file until it compacts; publish the same window.
        self.evict();
        Ok(())
    }

    /// Forget the current scan and publish nothing until the frames are
    /// rescanned, from `scanned_len` onward.
    fn reset(&mut self, scanned_len: u64) {
        self.offsets.clear();
        self.lengths.clear();
        self.first_sequence = 0;
        self.next_sequence = 0;
        self.payload_bytes = 0;
        self.scan_sequence = 0;
        self.scanned_len = scanned_len;
        self.started = false;
    }

    /// Drop the oldest published frames until the payload fits the writer's
    /// cap, mirroring [`Spool::evict`]. Evicted frames stay in the file until
    /// the writer compacts them away, so a reader that scans from byte zero
    /// sees them again on the next refresh and drops them again here.
    fn evict(&mut self) {
        if self.payload_bytes <= self.max_payload_bytes {
            return;
        }
        let mut evicted = 0usize;
        let mut freed = 0u64;
        while self.payload_bytes - freed > self.max_payload_bytes && evicted < self.offsets.len() {
            freed += self.lengths[evicted] as u64;
            evicted += 1;
        }
        if evicted == 0 {
            return;
        }
        self.offsets.drain(..evicted);
        self.lengths.drain(..evicted);
        self.payload_bytes -= freed;
        self.first_sequence += evicted as u64;
    }

    /// The sequence of the frame at the start of the file, read from its header
    /// alone so an incremental scan is not disturbed.
    fn front_sequence(&mut self) -> io::Result<Option<u64>> {
        let resume = self.file.stream_position()?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; HEADER_BYTES];
        let front = match self.file.read_exact(&mut header) {
            Ok(()) if header[..4] != MAGIC => return Err(invalid("invalid output frame magic")),
            Ok(()) => Some(u64::from_le_bytes(header[8..16].try_into().unwrap())),
            // Empty or mid-write: the writer is rewriting the front, so the
            // caller rescans once it settles.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => None,
            Err(error) => return Err(error),
        };
        self.file.seek(SeekFrom::Start(resume))?;
        Ok(front)
    }

    /// The cursor after the last complete frame.
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// The oldest sequence this reader still publishes. The writer's retention
    /// window evicts whole frames but leaves them in the file until it
    /// compacts, so the published head can be newer than the file's front.
    pub fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    /// Page retained frames using the cursor and captured job state.
    pub fn page(
        &mut self,
        cursor: u64,
        max_bytes: u32,
        eof: bool,
        truncated: bool,
    ) -> io::Result<OutputPageV1> {
        if !(MAX_FRAME_BYTES as u32..=MAX_PAGE_BYTES).contains(&max_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output page size outside v1 bounds",
            ));
        }
        if cursor > self.next_sequence {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "future output cursor",
            ));
        }
        // A cursor below the published head clamps to the oldest published
        // frame, matching [`Spool::page`]; frames the retention window evicted
        // are not served even while they remain in the file.
        let start = cursor.max(self.first_sequence);
        let index = (start - self.first_sequence) as usize;
        let offset = self.offsets.get(index).copied().unwrap_or(self.scanned_len);
        self.file.seek(SeekFrom::Start(offset))?;
        let mut expected = start;
        let mut chunks = Vec::new();
        let mut total = 0usize;
        while expected < self.next_sequence {
            let position = self.file.stream_position()?;
            let frame =
                read_frame(&mut self.file)?.ok_or_else(|| invalid("committed frame missing"))?;
            if frame.sequence != expected {
                return Err(invalid("output sequence mismatch"));
            }
            // Charging each chunk's encoding overhead bounds the encoded page;
            // the first chunk always fits so a reader always progresses.
            let cost = frame.bytes.len() + OUTPUT_CHUNK_OVERHEAD_BYTES;
            if !chunks.is_empty() && total + cost > max_bytes as usize {
                self.file.seek(SeekFrom::Start(position))?;
                break;
            }
            total += cost;
            expected += 1;
            chunks.push(frame);
        }
        Ok(OutputPageV1 {
            chunks,
            next_cursor: expected,
            truncated,
            eof: eof && expected == self.next_sequence,
        })
    }
}
