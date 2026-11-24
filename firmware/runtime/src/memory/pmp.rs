//! Standard physical memory protection (PMP) planning.

use csr::machine::{PmpPermission, PmpRange};

use crate::{Error, Result};

const STANDARD_PMP_ENTRY_COUNT: usize = 8;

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

/// Plans standard PMP entries isolating firmware sections within eight slots.
///
/// Omits the empty `[0..0)` TOR span when firmware is linked at `0x0`, and drops
/// the redundant `[firmware_end..firmware_ram.end)` TOR span covered by the
/// trailing catch-all entry.
pub fn plan_standard_pmp(
    firmware_ram: &core::ops::Range<usize>,
    firmware_start_address: usize,
    firmware_rodata_start_address: usize,
    firmware_rodata_end_address: usize,
    firmware_end_address: usize,
    noncacheable_alias_offset: Option<u64>,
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
        plan.push(PmpRange::Napot, PmpPermission::Rwx, usize::MAX)?;
    } else {
        plan.push(PmpRange::Tor, PmpPermission::Rwx, usize::MAX >> 2)?;
    }

    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_link_base_uses_four_entries() {
        let plan = plan_standard_pmp(
            &(0x0..0x2000_0000),
            0x0,
            0x2_0000,
            0x3_0000,
            0x24_0000,
            None,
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
                    range: PmpRange::Tor,
                    permission: PmpPermission::Rwx,
                    address: usize::MAX >> 2,
                },
            ]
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
                    range: PmpRange::Tor,
                    permission: PmpPermission::Rwx,
                    address: usize::MAX >> 2,
                },
            ]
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
}
