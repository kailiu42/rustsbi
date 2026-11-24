//! Standard physical memory protection (PMP) planning and NAPOT helpers.

use csr::machine::{PmpPermission, PmpRange};

use super::PhysAddrRange;
use crate::{Error, Result};

const STANDARD_PMP_ENTRY_COUNT: usize = 8;
const MAX_PHYS_ADDR_END: u64 = if cfg!(target_pointer_width = "32") {
    (1u64 << 34) - 1
} else {
    (1u64 << 56) - 1
};

/// An aligned power-of-two MMIO region encoded for NAPOT PMP isolation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PmpNapotRegion {
    start: u64,
    size: u64,
    address: usize,
}

impl PmpNapotRegion {
    /// Encodes `[start, start + size)` as a NAPOT `pmpaddr` value.
    ///
    /// Returns [`None`] when `size` is smaller than 8 bytes, not a power of
    /// two, `start` is not aligned to `size`, `start + size - 1` overflows
    /// `u64` or exceeds the architectural PMP physical-address limit (34-bit on
    /// RV32, 56-bit on RV64), or the shifted `pmpaddr` value exceeds `usize`.
    pub fn new(start: u64, size: u64) -> Option<Self> {
        if size < 8 || !size.is_power_of_two() || (start & (size - 1)) != 0 {
            return None;
        }
        let end_inclusive = start.checked_add(size - 1)?;
        if end_inclusive > MAX_PHYS_ADDR_END {
            return None;
        }
        let encoded = (start >> 2) | ((size >> 3) - 1);
        let address = usize::try_from(encoded).ok()?;
        Some(Self {
            start,
            size,
            address,
        })
    }

    /// Returns the physical start address of this NAPOT region.
    #[inline]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Returns the byte length of this NAPOT region.
    #[inline]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// Returns the inclusive physical end address of this NAPOT region.
    #[inline]
    pub const fn end_inclusive(self) -> u64 {
        self.start + (self.size - 1)
    }

    /// Returns the encoded `pmpaddr` CSR value for this region.
    #[inline]
    pub const fn encoded_address(self) -> usize {
        self.address
    }

    /// Coalesces non-empty `windows` into `[base, base + size)` when fully covered.
    ///
    /// Returns [`None`] when `windows` is empty, the enclosing region is not a
    /// valid NAPOT region, or any window falls outside `[base, base + size)`.
    pub fn coalesce_containing(base: u64, size: u64, windows: &[PhysAddrRange]) -> Option<Self> {
        if windows.is_empty() {
            return None;
        }
        let region = Self::new(base, size)?;
        let end_inclusive = region.end_inclusive();
        let is_covered = windows.iter().all(|window| {
            let start = window.start().as_usize() as u64;
            let last_byte = (window.end().as_usize() as u64).checked_sub(1);
            last_byte.is_some_and(|end| start >= base && end <= end_inclusive)
        });
        is_covered.then_some(region)
    }
}

/// One planned PMP entry ready to write to hardware CSRs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedPmpEntry {
    /// Address-matching mode for this entry.
    pub range: PmpRange,
    /// Lower-mode access permissions granted by this entry.
    pub permission: PmpPermission,
    /// Encoded `pmpaddr` value for this entry.
    pub address: usize,
}

impl PlannedPmpEntry {
    const OFF: Self = Self {
        range: PmpRange::Off,
        permission: PmpPermission::None,
        address: 0,
    };
}

/// Planned sequence of up to eight standard PMP entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandardPmpPlan {
    entries: [PlannedPmpEntry; STANDARD_PMP_ENTRY_COUNT],
    len: usize,
    alias_end_check: Option<(usize, usize)>,
}

impl StandardPmpPlan {
    fn new() -> Self {
        Self {
            entries: [PlannedPmpEntry::OFF; STANDARD_PMP_ENTRY_COUNT],
            len: 0,
            alias_end_check: None,
        }
    }

    fn push(
        &mut self,
        range: PmpRange,
        permission: PmpPermission,
        address: usize,
    ) -> Result<usize> {
        let index = self.len;
        if index >= self.entries.len() {
            return Err(Error::InvalidArgs);
        }
        self.entries[index] = PlannedPmpEntry {
            range,
            permission,
            address,
        };
        self.len += 1;
        Ok(index)
    }

    /// Returns the planned PMP entries in priority order.
    #[inline]
    pub fn entries(&self) -> &[PlannedPmpEntry] {
        &self.entries[..self.len]
    }

    /// Returns the `(entry_index, expected_address)` check for a V821 alias deny entry.
    #[inline]
    pub const fn alias_end_check(&self) -> Option<(usize, usize)> {
        self.alias_end_check
    }
}

/// Plans standard PMP entries isolating firmware sections and optional deny regions.
///
/// The trailing catch-all entry uses `NAPOT(usize::MAX)` so all platforms share
/// a compact layout that fits within eight architectural PMP slots. On RV32,
/// `NAPOT(usize::MAX)` permits the full hardware-addressable 34-bit physical
/// space rather than clamping to 32-bit `usize::MAX`.
///
/// Because RISC-V PMP resolves permissions using the lowest-numbered matching
/// entry, any `mmio_deny_regions` entry overlapping `[0, firmware_end_address)`
/// or a noncacheable firmware alias is rejected with [`Error::InvalidArgs`]. Also
/// returns [`Error::InvalidArgs`] if the resulting plan would exceed eight entries.
pub fn plan_standard_pmp(
    firmware_ram: &core::ops::Range<usize>,
    firmware_start_address: usize,
    firmware_rodata_start_address: usize,
    firmware_rodata_end_address: usize,
    firmware_end_address: usize,
    noncacheable_alias_offset: Option<u64>,
    mmio_deny_regions: &[PmpNapotRegion],
) -> Result<StandardPmpPlan> {
    let mut plan = StandardPmpPlan::new();

    if firmware_start_address > 0 {
        plan.push(
            PmpRange::Tor,
            PmpPermission::Rwx,
            firmware_start_address >> 2,
        )?;
    }
    plan.push(
        PmpRange::Tor,
        PmpPermission::R,
        firmware_rodata_start_address >> 2,
    )?;
    plan.push(
        PmpRange::Tor,
        PmpPermission::None,
        firmware_rodata_end_address >> 2,
    )?;
    // FIXME: should be `R`; `RW` temporarily allows S-mode DTB modification.
    plan.push(PmpRange::Tor, PmpPermission::Rw, firmware_end_address >> 2)?;

    let mut alias_range = None;
    if let Some(alias) = noncacheable_alias_offset {
        if !alias.is_power_of_two() || alias < firmware_ram.end as u64 {
            return Err(Error::InvalidArgs);
        }
        let start = (firmware_start_address as u64)
            .checked_add(alias)
            .ok_or(Error::InvalidArgs)?;
        let end = (firmware_end_address as u64)
            .checked_add(alias)
            .ok_or(Error::InvalidArgs)?;
        if end >> 2 > usize::MAX as u64 {
            return Err(Error::InvalidArgs);
        }
        // Deny the firmware alias before permitting the wider physical address space.
        plan.push(PmpRange::Off, PmpPermission::None, (start >> 2) as usize)?;
        let end_address = (end >> 2) as usize;
        let end_index = plan.push(PmpRange::Tor, PmpPermission::None, end_address)?;
        plan.alias_end_check = Some((end_index, end_address));
        alias_range = Some((start, end));
    }

    for region in mmio_deny_regions {
        if region.start() < firmware_end_address as u64 {
            return Err(Error::InvalidArgs);
        }
        if let Some((alias_start, alias_end)) = alias_range
            && region.start() < alias_end
            && region.end_inclusive() >= alias_start
        {
            return Err(Error::InvalidArgs);
        }
        plan.push(
            PmpRange::Napot,
            PmpPermission::None,
            region.encoded_address(),
        )?;
    }

    plan.push(PmpRange::Napot, PmpPermission::Rwx, usize::MAX)?;
    Ok(plan)
}

/// Decodes a NAPOT `pmpaddr` CSR value into an inclusive `(start, end)` physical
/// address range.
///
/// `napot_all_ones` is the hardware read-back of writing `usize::MAX` into a
/// NAPOT `pmpaddr` register (or `0` if unknown). On cores with coarse PMP
/// granularity that read unimplemented low `pmpaddr` bits as zero even in NAPOT
/// mode (such as T-Head C920), `napot_all_ones.trailing_zeros()` recovers those
/// implicit trailing ones.
pub fn decode_napot_range(address: usize, napot_all_ones: usize) -> (u64, u64) {
    let low_zero_mask = if napot_all_ones != 0 {
        (1u64 << napot_all_ones.trailing_zeros()) - 1
    } else {
        0
    };
    let effective = (address as u64) | low_zero_mask;
    let full_mask = (napot_all_ones as u64) | low_zero_mask;
    if full_mask != 0 && effective == full_mask {
        let end = if effective >= (1u64 << 62) {
            u64::MAX
        } else {
            (effective << 2) | 0x3
        };
        return (0, end);
    }
    let trailing_ones = effective.trailing_ones();
    if trailing_ones >= 61 {
        return (0, u64::MAX);
    }
    let mask = (1u64 << trailing_ones) - 1;
    let base = (effective & !mask) << 2;
    let end = base | (mask << 3) | 0x7;
    (base, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PhysAddr;

    fn first_match_permission(plan: &StandardPmpPlan, phys_addr: u64) -> Option<PmpPermission> {
        let mut prev_top = 0u64;
        for entry in plan.entries() {
            let matches = match entry.range {
                PmpRange::Off => false,
                PmpRange::Tor => {
                    let top = (entry.address as u64) << 2;
                    phys_addr >= prev_top && phys_addr < top
                }
                PmpRange::Na4 => {
                    let start = (entry.address as u64) << 2;
                    phys_addr >= start && phys_addr < start + 4
                }
                PmpRange::Napot => {
                    let (start, end) = decode_napot_range(entry.address, 0);
                    phys_addr >= start && phys_addr <= end
                }
            };
            if matches {
                return Some(entry.permission);
            }
            prev_top = (entry.address as u64) << 2;
        }
        None
    }

    #[test]
    fn zero_link_base_without_mmio_deny_uses_four_entries() {
        let plan = plan_standard_pmp(
            &(0x0..0x2000_0000),
            0x0,
            0x2_0000,
            0x3_0000,
            0x24_0000,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(plan.alias_end_check(), None);
        assert_eq!(
            plan.entries(),
            &[
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::R,
                    address: 0x2_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::None,
                    address: 0x3_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::Rw,
                    address: 0x24_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Napot,
                    permission: PmpPermission::Rwx,
                    address: usize::MAX,
                },
            ]
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn zero_link_base_with_sg2042_mmio_deny_uses_six_entries() {
        let mswi = PmpNapotRegion::new(0x70_9400_0000, 0x4000).unwrap();
        let mtimer = PmpNapotRegion::new(0x70_ac00_0000, 0x10_0000).unwrap();
        let plan = plan_standard_pmp(
            &(0x0..0x2000_0000),
            0x0,
            0x2_0000,
            0x3_0000,
            0x24_0000,
            None,
            &[mswi, mtimer],
        )
        .unwrap();
        assert_eq!(plan.entries().len(), 6);
        assert_eq!(
            plan.entries()[3],
            PlannedPmpEntry {
                range: PmpRange::Napot,
                permission: PmpPermission::None,
                address: mswi.encoded_address(),
            }
        );
        assert_eq!(
            plan.entries()[4],
            PlannedPmpEntry {
                range: PmpRange::Napot,
                permission: PmpPermission::None,
                address: mtimer.encoded_address(),
            }
        );
        assert_eq!(
            plan.entries()[5],
            PlannedPmpEntry {
                range: PmpRange::Napot,
                permission: PmpPermission::Rwx,
                address: usize::MAX,
            }
        );
        assert_eq!(
            first_match_permission(&plan, 0x70_9400_0000),
            Some(PmpPermission::None)
        );
        assert_eq!(
            first_match_permission(&plan, 0x70_ac0f_c000),
            Some(PmpPermission::None)
        );
        assert_eq!(
            first_match_permission(&plan, 0x70_a000_0000),
            Some(PmpPermission::Rwx)
        );
    }

    #[test]
    fn nonzero_link_base_qemu_uses_five_entries() {
        let plan = plan_standard_pmp(
            &(0x8000_0000..0x9000_0000),
            0x8000_0000,
            0x8002_0000,
            0x8003_0000,
            0x8008_0000,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(plan.alias_end_check(), None);
        assert_eq!(
            plan.entries(),
            &[
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::Rwx,
                    address: 0x8000_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::R,
                    address: 0x8002_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::None,
                    address: 0x8003_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Tor,
                    permission: PmpPermission::Rw,
                    address: 0x8008_0000 >> 2,
                },
                PlannedPmpEntry {
                    range: PmpRange::Napot,
                    permission: PmpPermission::Rwx,
                    address: usize::MAX,
                },
            ]
        );
    }

    #[test]
    fn nonzero_link_base_rejects_low_mmio_deny_and_enforces_high_deny() {
        let low_deny = PmpNapotRegion::new(0x0200_0000, 0x4000).unwrap();
        assert_eq!(
            plan_standard_pmp(
                &(0x8000_0000..0x9000_0000),
                0x8000_0000,
                0x8002_0000,
                0x8003_0000,
                0x8008_0000,
                None,
                &[low_deny],
            ),
            Err(Error::InvalidArgs)
        );

        let high_deny = PmpNapotRegion::new(0x9000_0000, 0x4000).unwrap();
        let plan = plan_standard_pmp(
            &(0x8000_0000..0xa000_0000),
            0x8000_0000,
            0x8002_0000,
            0x8003_0000,
            0x8008_0000,
            None,
            &[high_deny],
        )
        .unwrap();
        assert_eq!(plan.entries().len(), 6);
        assert_eq!(
            first_match_permission(&plan, 0x9000_1000),
            Some(PmpPermission::None)
        );
        assert_eq!(
            first_match_permission(&plan, 0x0200_1000),
            Some(PmpPermission::Rwx)
        );
        assert_eq!(
            first_match_permission(&plan, 0x9001_0000),
            Some(PmpPermission::Rwx)
        );
    }

    #[test]
    fn exceeding_eight_pmp_entries_returns_invalid_args() {
        let denies = [
            PmpNapotRegion::new(0x1000_0000, 0x1000).unwrap(),
            PmpNapotRegion::new(0x1001_0000, 0x1000).unwrap(),
            PmpNapotRegion::new(0x1002_0000, 0x1000).unwrap(),
            PmpNapotRegion::new(0x1003_0000, 0x1000).unwrap(),
            PmpNapotRegion::new(0x1004_0000, 0x1000).unwrap(),
        ];
        assert_eq!(
            plan_standard_pmp(
                &(0x0..0x2000_0000),
                0x0,
                0x2_0000,
                0x3_0000,
                0x24_0000,
                None,
                &denies,
            ),
            Err(Error::InvalidArgs)
        );
    }

    #[test]
    fn v821_alias_fits_within_eight_entries_and_sets_alias_check() {
        let alias = 0x8000_0000u64;
        let plan = plan_standard_pmp(
            &(0x4000_0000..0x4800_0000),
            0x4000_0000,
            0x4001_0000,
            0x4001_8000,
            0x4004_0000,
            Some(alias),
            &[],
        )
        .unwrap();
        assert_eq!(plan.entries().len(), 7);
        assert_eq!(
            plan.alias_end_check(),
            Some((5, ((0x4004_0000u64 + alias) >> 2) as usize))
        );
        assert_eq!(
            plan.entries()[4],
            PlannedPmpEntry {
                range: PmpRange::Off,
                permission: PmpPermission::None,
                address: ((0x4000_0000u64 + alias) >> 2) as usize,
            }
        );
        assert_eq!(
            plan.entries()[5],
            PlannedPmpEntry {
                range: PmpRange::Tor,
                permission: PmpPermission::None,
                address: ((0x4004_0000u64 + alias) >> 2) as usize,
            }
        );
        assert_eq!(
            plan.entries()[6],
            PlannedPmpEntry {
                range: PmpRange::Napot,
                permission: PmpPermission::Rwx,
                address: usize::MAX,
            }
        );
    }

    #[test]
    fn napot_region_validation_and_coalesce_cases() {
        assert!(PmpNapotRegion::new(0x1000, 0).is_none());
        assert!(PmpNapotRegion::new(0x1000, 4).is_none());
        assert!(PmpNapotRegion::new(0x1000, 0x3000).is_none());
        assert!(PmpNapotRegion::new(0x1000, 0x2000).is_none());
        assert!(PmpNapotRegion::new(0x0, 0x1000).is_some());

        let win0 = PhysAddrRange::from_start_len(PhysAddr::new(0x1000_4000), 0xc000).unwrap();
        let win15 = PhysAddrRange::from_start_len(PhysAddr::new(0x100f_4000), 0xc000).unwrap();
        let outside = PhysAddrRange::from_start_len(PhysAddr::new(0x1010_0000), 0x4000).unwrap();

        assert!(PmpNapotRegion::coalesce_containing(0x1000_0000, 0x10_0000, &[]).is_none());
        let coalesced =
            PmpNapotRegion::coalesce_containing(0x1000_0000, 0x10_0000, &[win0, win15]).unwrap();
        assert_eq!(
            coalesced,
            PmpNapotRegion::new(0x1000_0000, 0x10_0000).unwrap()
        );
        assert!(
            PmpNapotRegion::coalesce_containing(0x1000_0000, 0x10_0000, &[win0, outside]).is_none()
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn decode_napot_range_64bit_and_c920_coarse_granularity() {
        let mtimer0 = PhysAddrRange::from_start_len(PhysAddr::new(0x70_ac00_4000), 0xc000).unwrap();
        let mtimer15 =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_ac0f_4000), 0xc000).unwrap();
        assert_eq!(
            PmpNapotRegion::coalesce_containing(0x70_ac00_0000, 0x10_0000, &[mtimer0, mtimer15]),
            PmpNapotRegion::new(0x70_ac00_0000, 0x10_0000)
        );

        // C920 implements 4 KiB PMP granularity: the low 9 bits of pmpaddr read as 0.
        let c920_all_ones = 0x003f_ffff_ffff_fe00usize;
        assert_eq!(
            decode_napot_range(c920_all_ones, c920_all_ones),
            (0, 0x00ff_ffff_ffff_ffff)
        );

        let mswi = PmpNapotRegion::new(0x70_9400_0000, 0x4000).unwrap();
        assert_eq!(
            decode_napot_range(mswi.encoded_address(), c920_all_ones),
            (0x70_9400_0000, 0x70_9400_3fff)
        );

        let mtimer = PmpNapotRegion::new(0x70_ac00_0000, 0x10_0000).unwrap();
        assert_eq!(
            decode_napot_range(mtimer.encoded_address(), c920_all_ones),
            (0x70_ac00_0000, 0x70_ac0f_ffff)
        );

        // Exact-readback catch-all on RV64 and 32-bit coarse-readback catch-all.
        assert_eq!(decode_napot_range(usize::MAX, usize::MAX), (0, u64::MAX));
        assert_eq!(
            decode_napot_range(0xffff_fe00, 0xffff_fe00),
            (0, 0x3_ffff_ffff)
        );
        assert!(PmpNapotRegion::new(1u64 << 56, 0x1000).is_none());
        assert!(PmpNapotRegion::new(0, 1u64 << 57).is_none());
        assert!(PmpNapotRegion::new(0x00ff_ffff_ffff_f000, 0x1000).is_some());
    }

    #[test]
    fn mmio_deny_overlapping_firmware_or_alias_is_rejected() {
        let fw_overlap = PmpNapotRegion::new(0x8001_0000, 0x4000).unwrap();
        assert_eq!(
            plan_standard_pmp(
                &(0x8000_0000..0x9000_0000),
                0x8000_0000,
                0x8002_0000,
                0x8003_0000,
                0x8008_0000,
                None,
                &[fw_overlap],
            ),
            Err(Error::InvalidArgs)
        );

        let zero_base_fw_overlap = PmpNapotRegion::new(0x0, 0x1000).unwrap();
        assert_eq!(
            plan_standard_pmp(
                &(0x0..0x2000_0000),
                0x0,
                0x2_0000,
                0x3_0000,
                0x24_0000,
                None,
                &[zero_base_fw_overlap],
            ),
            Err(Error::InvalidArgs)
        );

        let alias_overlap = PmpNapotRegion::new(0xc000_0000, 0x1_0000).unwrap();
        assert_eq!(
            plan_standard_pmp(
                &(0x4000_0000..0x4800_0000),
                0x4000_0000,
                0x4001_0000,
                0x4001_8000,
                0x4004_0000,
                Some(0x8000_0000),
                &[alias_overlap],
            ),
            Err(Error::InvalidArgs)
        );
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn rv32_napot_bounds_and_catch_all_decode() {
        assert!(PmpNapotRegion::new(0, 1u64 << 35).is_none());
        assert!(PmpNapotRegion::new(0, 1u64 << 34).is_some());
        assert!(PmpNapotRegion::new(0x4_0000_0000, 0x1000).is_none());
        assert!(PmpNapotRegion::new(0x3_ffff_f000, 0x1000).is_some());
        assert_eq!(
            decode_napot_range(usize::MAX, usize::MAX),
            (0, 0x3_ffff_ffff)
        );
        assert_eq!(
            decode_napot_range(0xffff_fe00, 0xffff_fe00),
            (0, 0x3_ffff_ffff)
        );
    }
}
