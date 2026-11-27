use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use csr::machine::TargetPrivilege as MPP;
use runtime::{
    Error, FdtNode, Result, boot,
    hart::{self, HartId, PerHart, Xlen},
    timer,
};
use spin::Once;

use super::pmu;
use csr::{
    machine::{self, CBCFE, CBIE, CBZE, CacheBlockInvalidateMode, FeatureState},
    values::counter::InhibitedCounters,
};

const _: () = assert!(Extension::COUNT <= u32::BITS as usize);

const fn encode_privileged_version(version: PrivilegedVersion) -> u8 {
    match version {
        PrivilegedVersion::Unknown => 0,
        PrivilegedVersion::Version1_10 => 1,
        PrivilegedVersion::Version1_11 => 2,
        PrivilegedVersion::Version1_12 => 3,
    }
}

const fn decode_privileged_version(bits: u8) -> PrivilegedVersion {
    match bits {
        1 => PrivilegedVersion::Version1_10,
        2 => PrivilegedVersion::Version1_11,
        3 => PrivilegedVersion::Version1_12,
        _ => PrivilegedVersion::Unknown,
    }
}

const fn encode_supervisor_xlen(xlen: Option<Xlen>) -> u8 {
    match xlen {
        None => 0,
        Some(Xlen::X32) => 1,
        Some(Xlen::X64) => 2,
        Some(Xlen::X128) => 3,
    }
}

const fn decode_supervisor_xlen(bits: u8) -> Option<Xlen> {
    match bits {
        1 => Some(Xlen::X32),
        2 => Some(Xlen::X64),
        3 => Some(Xlen::X128),
        _ => None,
    }
}

/// SBI-related features and privilege state for one hart.
#[derive(Default)]
pub struct HartFeatures {
    extensions: AtomicU32,
    privileged_version: AtomicU8,
    supervisor_xlen: AtomicU8,
    mhpm_mask: AtomicU32,
    privilege_checked: AtomicBool,
}

impl HartFeatures {
    pub fn privileged_version(&self) -> PrivilegedVersion {
        decode_privileged_version(self.privileged_version.load(Ordering::Acquire))
    }

    pub fn mhpm_mask(&self) -> u32 {
        self.mhpm_mask.load(Ordering::Acquire)
    }
}

/// Per-hart feature records, published before platform discovery.
static FEATURES: Once<PerHart<HartFeatures>> = Once::new();

/// Creates one feature record per enabled hart on the boot hart.
///
/// The caller must run this after Runtime publishes the hart topology
/// and before platform discovery seeds secondary harts' features.
pub(crate) fn init() -> Result<()> {
    FEATURES.try_call_once(|| PerHart::new(|_| HartFeatures::default()))?;
    Ok(())
}

#[inline]
fn features(hart: HartId) -> &'static HartFeatures {
    FEATURES
        .get()
        .expect("BUG: hart feature state used before initialization")
        .get(hart)
}

#[inline]
pub(crate) fn has_extension(hart: HartId, extension: Extension) -> bool {
    let mask = 1u32 << extension.index();
    features(hart).extensions.load(Ordering::Acquire) & mask != 0
}

#[inline]
pub(crate) fn privileged_version(hart: HartId) -> PrivilegedVersion {
    features(hart).privileged_version()
}

#[inline]
pub(crate) fn supervisor_xlen(hart: HartId) -> Option<Xlen> {
    decode_supervisor_xlen(features(hart).supervisor_xlen.load(Ordering::Acquire))
}

#[inline]
pub(crate) fn hart_privilege_checked(hart: HartId) -> bool {
    features(hart).privilege_checked.load(Ordering::Acquire)
}

pub(crate) fn enabled_harts() -> impl Iterator<Item = HartId> {
    HartId::all().filter(|hart| hart_privilege_checked(*hart))
}

/// Returns one hart's privileged version and counter mask.
pub(crate) fn counter_topology(hart: HartId) -> (PrivilegedVersion, u32) {
    let features = features(hart);
    (features.privileged_version(), features.mhpm_mask())
}

pub use runtime::hart::PrivilegedVersion;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Extension {
    Sstc = 0,
    Hypervisor = 1,
    Smaia = 2,
    Svpbmt = 3,
    Zkr = 4,
    Zicbom = 5,
    Zicboz = 6,
    // Remember to increment `Extension::COUNT` while implementing new extensions.
}

impl Extension {
    pub const COUNT: usize = 7;

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sstc => "sstc",
            Self::Hypervisor => "h",
            Self::Smaia => "smaia", // TODO: Verify with the device-tree specification.
            Self::Svpbmt => "svpbmt",
            Self::Zkr => "zkr",
            Self::Zicbom => "zicbom",
            Self::Zicboz => "zicboz",
        }
    }

    #[inline]
    pub const fn index(&self) -> usize {
        *self as usize
    }

    pub fn iter() -> impl Iterator<Item = Self> {
        [
            Self::Sstc,
            Self::Hypervisor,
            Self::Smaia,
            Self::Svpbmt,
            Self::Zkr,
            Self::Zicbom,
            Self::Zicboz,
        ]
        .into_iter()
    }
}

/// Parses the extensions reported for one CPU node.
pub(crate) fn parse_extensions(cpu: FdtNode<'_, '_>) -> [bool; Extension::COUNT] {
    let mut extensions = [false; Extension::COUNT];
    if let Some(property) = cpu.property("riscv,isa-extensions") {
        for name in property.value.split(|byte| *byte == 0) {
            for extension in Extension::iter() {
                extensions[extension.index()] |= name == extension.as_str().as_bytes();
            }
        }
    } else if let Some(isa) = cpu
        .property("riscv,isa")
        .and_then(|property| property.as_str())
    {
        for part in isa.split('_') {
            for extension in Extension::iter() {
                let name = extension.as_str();
                extensions[extension.index()] |=
                    part == name || (name.len() == 1 && part.contains(name));
            }
        }
    }

    extensions
}

/// Installs the extensions parsed from one enabled CPU node.
pub(crate) fn install_extensions(hart: HartId, extensions: [bool; Extension::COUNT]) {
    let mut mask = 0u32;
    for extension in Extension::iter() {
        if extensions[extension.index()] {
            mask |= 1u32 << extension.index();
        }
    }
    features(hart).extensions.store(mask, Ordering::Release);
}

fn detect_privileged_version(hart: HartId) {
    let privileged_version = hart::detect_privileged_version();
    features(hart).privileged_version.store(
        encode_privileged_version(privileged_version),
        Ordering::Release,
    );
}

fn detect_mhpm_counters(hart: HartId) {
    // SAFETY:
    // 1. This hart is in M-mode with a valid Runtime stack and trap entry;
    //    `mscratch` is zero and `MPRV` is clear.
    // 2. This hart exclusively owns its counters during startup and permits
    //    the probe to modify them before enabling SBI services.
    let mhpm_mask = unsafe { hart::detect_performance_counters() };

    features(hart).mhpm_mask.store(mhpm_mask, Ordering::Release);
    // The PMU state snapshots the counter topology; rebuild it now that
    // the mask is known.
    pmu::init_current(hart, mhpm_mask);
}

fn detect_hypervisor(hart: HartId) {
    let bit = 1u32 << Extension::Hypervisor.index();
    let extensions = &features(hart).extensions;
    if hart::has_hypervisor() {
        extensions.fetch_or(bit, Ordering::AcqRel);
    } else {
        extensions.fetch_and(!bit, Ordering::AcqRel);
    }
}

fn detect_supervisor_xlen(hart: HartId) {
    let xlen = hart::supervisor_xlen();
    features(hart)
        .supervisor_xlen
        .store(encode_supervisor_xlen(xlen), Ordering::Release);
}

/// Detects the current hart's hardware features after device-tree discovery.
/// `hart` must identify the current hart.
pub fn detect_hart_features(hart: HartId) {
    detect_hypervisor(hart);
    detect_privileged_version(hart);
    detect_supervisor_xlen(hart);
    detect_mhpm_counters(hart);
}

/// Checks that this hart supports the requested privilege mode.
///
/// `hart` must identify the current hart.
/// Returns an error if the hart does not support the requested privilege mode.
pub fn check_next_stage_privilege(hart: HartId, next_mode: MPP) -> Result<()> {
    match next_mode {
        MPP::Supervisor => {
            if !hart::supports_privilege(MPP::Supervisor) {
                return Err(Error::NotSupported);
            }
            features(hart)
                .privilege_checked
                .store(true, Ordering::Release);
        }
        MPP::User => {
            if !hart::supports_privilege(MPP::User) {
                return Err(Error::NotSupported);
            }
            features(hart)
                .privilege_checked
                .store(true, Ordering::Release);
        }
        _ => {}
    }
    Ok(())
}

/// Configures the current hart's environment for supervisor handoff.
///
/// `hart` must identify the current hart.
/// Runtime boot owns delegation, counter access and trap-vector setup.
pub fn configure_hart_environment(hart: HartId) -> Result<()> {
    // Standard Sv32 and Svpbmt page tables must not use T-Head MAEE.
    if cfg!(target_pointer_width = "32") || has_extension(hart, Extension::Svpbmt) {
        // SAFETY:
        // 1. M-mode startup has installed Runtime trap entry, set `mscratch` to
        //    zero, and cleared `MPRV`.
        // 2. No lower-mode address space is active on this hart during startup.
        unsafe { boot::disable_thead_maee() };
    }
    let hart_priv_version = privileged_version(hart);
    if hart_priv_version >= PrivilegedVersion::Version1_11 {
        // SAFETY: Startup owns this hart's counter initialization. The PMU
        // does not coordinate cycle-counter control shared with other harts.
        unsafe { machine::CounterInhibit::write(InhibitedCounters::programmable()) };
    }
    timer::init_hart()?;
    if hart_priv_version >= PrivilegedVersion::Version1_12 {
        let cache_management = has_extension(hart, Extension::Zicbom);
        let cache_zero = has_extension(hart, Extension::Zicboz);
        // SAFETY: Startup owns this hart's environment configuration.
        unsafe {
            machine::EnvironmentConfig::modify(|_, value| {
                value.set::<CBIE>(if cache_management {
                    CacheBlockInvalidateMode::Invalidate
                } else {
                    CacheBlockInvalidateMode::Disabled
                });
                value.set::<CBCFE>(FeatureState::from(cache_management));
                value.set::<CBZE>(FeatureState::from(cache_zero));
            });
        }
        // Follow the device tree: C907 firmware also describes its RV32
        // page-memory-type extension as Svpbmt and requires PBMTE.
        if has_extension(hart, Extension::Svpbmt) {
            #[cfg(target_pointer_width = "64")]
            use csr::machine::{EnvironmentConfig as MemoryConfig, PBMTE as MemoryTypeEnable};
            #[cfg(target_pointer_width = "32")]
            use csr::machine::{EnvironmentConfigHigh as MemoryConfig, PBMTEH as MemoryTypeEnable};
            // SAFETY: Startup configures this hart before lower-mode entry.
            unsafe {
                MemoryConfig::modify(|_, value| {
                    value.set::<MemoryTypeEnable>(FeatureState::Enabled)
                })
            };
        }
        // The S-mode access to the Zkr `seed` CSR is gated under `mseccfg.SSEED`.
        if has_extension(hart, Extension::Zkr) {
            boot::enable_supervisor_seed();
        }
        boot::configure_state_access(has_extension(hart, Extension::Smaia));
    }
    Ok(())
}
