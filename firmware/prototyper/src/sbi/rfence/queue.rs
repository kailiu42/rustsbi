//! Pending remote fences and completion acknowledgements.

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};
use runtime::{
    fence::{FlushRange, LocalFence},
    hart::{HartId, PerHart},
};
use spin::Once;

/// Number of source-hart inbox bits packed into each atomic word.
pub(super) const BITS_PER_WORD: usize = usize::BITS as usize;

/// Inline bitmap words cover up to 256 harts on RV64 (128 on RV32) without extra heap allocations.
const INLINE_WORDS: usize = 4;

/// Extra inbox words allocated in 128-byte-aligned chunks beyond [`INLINE_WORDS`].
const BLOCK_WORDS: usize = 16;

const VARIANT_INSTRUCTION: u8 = 0;
const VARIANT_SUPERVISOR: u8 = 1;
const VARIANT_GUEST_PHYSICAL: u8 = 2;
const VARIANT_GUEST_VIRTUAL: u8 = 3;
const VARIANT_MASK: u8 = 0b11;

const FLAG_PAGES: u8 = 1 << 2;
const FLAG_HAS_ASID: u8 = 1 << 3;
const FLAG_HAS_VMID: u8 = 1 << 4;

#[repr(align(128))]
struct WordBlock([AtomicUsize; BLOCK_WORDS]);

impl WordBlock {
    fn new() -> Self {
        Self([const { AtomicUsize::new(0) }; BLOCK_WORDS])
    }
}

/// Lock-free bitmap inbox holding one pending bit per source hart.
///
/// Because each hart issues at most one synchronous RFENCE at a time, at most
/// one request from any given source hart can ever be in flight to this target.
#[repr(align(128))]
struct RequestInbox {
    inline: [AtomicUsize; INLINE_WORDS],
    extra: Box<[WordBlock]>,
    word_count: usize,
}

impl RequestInbox {
    fn new(hart_count: usize) -> Self {
        let word_count = hart_count.div_ceil(BITS_PER_WORD);
        let extra_words = word_count.saturating_sub(INLINE_WORDS);
        let extra_blocks = extra_words.div_ceil(BLOCK_WORDS);
        let extra = if extra_blocks == 0 {
            Box::default()
        } else {
            (0..extra_blocks).map(|_| WordBlock::new()).collect()
        };
        Self {
            inline: [const { AtomicUsize::new(0) }; INLINE_WORDS],
            extra,
            word_count,
        }
    }

    #[inline]
    fn word(&self, word_idx: usize) -> &AtomicUsize {
        debug_assert!(word_idx < self.word_count);
        if word_idx < INLINE_WORDS {
            &self.inline[word_idx]
        } else {
            let offset = word_idx - INLINE_WORDS;
            &self.extra[offset / BLOCK_WORDS].0[offset % BLOCK_WORDS]
        }
    }

    #[inline]
    fn word_count(&self) -> usize {
        self.word_count
    }

    #[inline]
    fn post(&self, source_hart: HartId) {
        let index = source_hart.index();
        let word_idx = index / BITS_PER_WORD;
        let mask = 1usize << (index % BITS_PER_WORD);
        self.word(word_idx).fetch_or(mask, Ordering::Release);
    }

    fn cancel(&self, source_hart: HartId) -> bool {
        let index = source_hart.index();
        let word_idx = index / BITS_PER_WORD;
        let mask = 1usize << (index % BITS_PER_WORD);
        let prev = self.word(word_idx).fetch_and(!mask, Ordering::AcqRel);
        prev & mask != 0
    }

    #[inline]
    fn has_pending(&self) -> bool {
        (0..self.word_count).any(|word_idx| self.word(word_idx).load(Ordering::Relaxed) != 0)
    }

    #[inline]
    fn take_word(&self, word_idx: usize) -> usize {
        self.word(word_idx).swap(0, Ordering::Acquire)
    }
}

/// Active fence parameters published by the source hart for all remote targets to read.
///
/// The source writes this struct while `completions.is_sync()` holds and publishes
/// it via `inbox.post(..., Ordering::Release)`.
#[repr(align(128))]
struct PublishedRequest {
    meta: AtomicU8,
    start: AtomicUsize,
    size: AtomicUsize,
    stride: AtomicUsize,
    asid: AtomicUsize,
    vmid: AtomicUsize,
}

impl PublishedRequest {
    const fn new() -> Self {
        Self {
            meta: AtomicU8::new(VARIANT_INSTRUCTION),
            start: AtomicUsize::new(0),
            size: AtomicUsize::new(0),
            stride: AtomicUsize::new(0),
            asid: AtomicUsize::new(0),
            vmid: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn publish(&self, op: LocalFence) {
        let (variant, range, asid, vmid) = match op {
            LocalFence::Instruction => (VARIANT_INSTRUCTION, FlushRange::All, None, None),
            LocalFence::Supervisor { range, asid } => (VARIANT_SUPERVISOR, range, asid, None),
            LocalFence::GuestPhysical { range, vmid } => {
                (VARIANT_GUEST_PHYSICAL, range, None, vmid)
            }
            LocalFence::GuestVirtual { range, asid, vmid } => {
                (VARIANT_GUEST_VIRTUAL, range, asid, Some(vmid))
            }
        };

        let mut meta = variant;
        match range {
            FlushRange::All => {}
            FlushRange::Pages {
                start,
                size,
                stride,
            } => {
                meta |= FLAG_PAGES;
                self.start.store(start, Ordering::Relaxed);
                self.size.store(size, Ordering::Relaxed);
                self.stride.store(stride, Ordering::Relaxed);
            }
        }
        if let Some(asid) = asid {
            meta |= FLAG_HAS_ASID;
            self.asid.store(asid, Ordering::Relaxed);
        }
        if let Some(vmid) = vmid {
            meta |= FLAG_HAS_VMID;
            self.vmid.store(vmid, Ordering::Relaxed);
        }
        self.meta.store(meta, Ordering::Relaxed);
    }

    #[inline]
    fn load(&self) -> LocalFence {
        let meta = self.meta.load(Ordering::Relaxed);
        let range = if meta & FLAG_PAGES != 0 {
            FlushRange::Pages {
                start: self.start.load(Ordering::Relaxed),
                size: self.size.load(Ordering::Relaxed),
                stride: self.stride.load(Ordering::Relaxed),
            }
        } else {
            FlushRange::All
        };
        let asid = (meta & FLAG_HAS_ASID != 0).then(|| self.asid.load(Ordering::Relaxed));
        let vmid = (meta & FLAG_HAS_VMID != 0).then(|| self.vmid.load(Ordering::Relaxed));

        match meta & VARIANT_MASK {
            VARIANT_INSTRUCTION => LocalFence::Instruction,
            VARIANT_SUPERVISOR => LocalFence::Supervisor { range, asid },
            VARIANT_GUEST_PHYSICAL => LocalFence::GuestPhysical { range, vmid },
            VARIANT_GUEST_VIRTUAL => LocalFence::GuestVirtual {
                range,
                asid,
                vmid: vmid.expect("BUG: GuestVirtual RFENCE missing VMID"),
            },
            _ => unreachable!("BUG: invalid RFENCE variant tag"),
        }
    }
}

/// Outstanding requests originating from this hart.
// Keep completion updates separate from incoming queue updates for performance.
#[repr(align(128))]
struct CompletionTracker {
    pending: AtomicU32,
}

impl CompletionTracker {
    fn new() -> Self {
        Self {
            pending: AtomicU32::new(0),
        }
    }

    fn is_sync(&self) -> bool {
        if self.pending.load(Ordering::Relaxed) != 0 {
            return false;
        }
        core::sync::atomic::fence(Ordering::Acquire);
        true
    }

    fn add(&self) {
        self.pending.fetch_add(1, Ordering::Relaxed);
    }

    fn sub(&self) {
        self.pending.fetch_sub(1, Ordering::Release);
    }
}

/// State for remote fence operations involving one hart.
pub(crate) struct RFenceCell {
    inbox: RequestInbox,
    request: PublishedRequest,
    completions: CompletionTracker,
}

impl RFenceCell {
    fn new(hart_count: usize) -> Self {
        Self {
            inbox: RequestInbox::new(hart_count),
            request: PublishedRequest::new(),
            completions: CompletionTracker::new(),
        }
    }

    /// Returns a local view of this fence cell.
    #[inline]
    pub fn local(&self) -> LocalRFenceCell<'_> {
        LocalRFenceCell(self)
    }

    /// Returns a remote view of this fence cell.
    #[inline]
    pub fn remote(&self) -> RemoteRFenceCell<'_> {
        RemoteRFenceCell(self)
    }
}

struct RFenceState {
    cells: PerHart<RFenceCell>,
    harts: Box<[HartId]>,
}

/// Fence inboxes, published requests, and completion counters for every hart in the boot topology.
static RFENCE_STATE: Once<RFenceState> = Once::new();

/// Creates one fence cell per enabled hart on the boot hart.
///
/// The caller must run this after Runtime publishes the hart topology and
/// before any hart enqueues or services a remote fence.
pub(super) fn init() {
    RFENCE_STATE.call_once(|| {
        let hart_count = HartId::count();
        let cells = PerHart::new(|_| RFenceCell::new(hart_count))
            .expect("BUG: per-hart RFENCE state requires a published hart topology");
        let harts: Box<[HartId]> = HartId::all().collect();
        debug_assert_eq!(harts.len(), hart_count);
        RFenceState { cells, harts }
    });
}

fn rfence_state() -> &'static RFenceState {
    RFENCE_STATE
        .get()
        .expect("BUG: per-hart RFENCE state used before initialization")
}

/// Borrows a validated hart's fence cell.
pub(super) fn rfence_cell(hart: HartId) -> &'static RFenceCell {
    rfence_state().cells.get(hart)
}

/// Borrows the fence cell for compact topology index `index`.
pub(super) fn rfence_cell_by_index(index: usize) -> &'static RFenceCell {
    let state = rfence_state();
    state.cells.get(state.harts[index])
}

/// A view of an [`RFenceCell`] for operations on the current hart.
pub struct LocalRFenceCell<'a>(&'a RFenceCell);

/// A view of an [`RFenceCell`] for operations from other harts.
pub struct RemoteRFenceCell<'a>(&'a RFenceCell);

impl LocalRFenceCell<'_> {
    /// Stages a fence operation for remote target harts to read.
    #[inline]
    pub fn publish(&self, op: LocalFence) {
        self.0.request.publish(op);
    }

    /// Returns whether any source hart has a pending fence request in this inbox.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.0.inbox.has_pending()
    }

    /// Returns the number of atomic bitmap words in this inbox.
    #[inline]
    pub fn word_count(&self) -> usize {
        self.0.inbox.word_count()
    }

    /// Atomically claims all pending source bits in bitmap word `word_idx`.
    #[inline]
    pub fn take_word(&self, word_idx: usize) -> usize {
        self.0.inbox.take_word(word_idx)
    }

    /// Checks if all synchronization operations are complete.
    pub fn is_sync(&self) -> bool {
        self.0.completions.is_sync()
    }

    /// Increments the synchronization counter.
    pub fn add(&self) {
        self.0.completions.add();
    }
}

impl RemoteRFenceCell<'_> {
    /// Marks a pending fence request from `source_hart` in this hart's inbox.
    #[inline]
    pub(crate) fn post(&self, source_hart: HartId) {
        self.0.inbox.post(source_hart);
    }

    /// Cancels `source_hart`'s pending bit after an IPI send failure.
    pub(crate) fn cancel(&self, source_hart: HartId) -> bool {
        self.0.inbox.cancel(source_hart)
    }

    /// Loads the fence operation currently published by this hart.
    #[inline]
    pub fn load_request(&self) -> LocalFence {
        self.0.request.load()
    }

    /// Decrements the synchronization counter.
    pub fn sub(&self) {
        self.0.completions.sub();
    }
}
