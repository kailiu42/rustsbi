//! SG2042 SoC capability recognized from the Devicetree root.
//!
//! All SG2042 cores are 64-bit RISC-V T-Head C920 cores.
//!
//! # References
//!
//! - [Linux SG2042 Devicetree](https://github.com/torvalds/linux/blob/a3a8c25c59f8024eb70a460767ff0d7bcb213338/arch/riscv/boot/dts/sophgo/sg2042.dtsi):
//!   `sophgo,sg2042` root compatible.
//! - [Linux SG2042 CPU Devicetree](https://github.com/torvalds/linux/blob/a3a8c25c59f8024eb70a460767ff0d7bcb213338/arch/riscv/boot/dts/sophgo/sg2042-cpus.dtsi):
//!   64-core RV64 T-Head C920 topology.
//! - [Linux Milk-V Pioneer Devicetree](https://github.com/torvalds/linux/blob/a3a8c25c59f8024eb70a460767ff0d7bcb213338/arch/riscv/boot/dts/sophgo/sg2042-milkv-pioneer.dts):
//!   `milkv,pioneer` and `sophgo,sg2042` board compatible.
//! - [OpenSBI SG2042 platform](https://github.com/riscv-software-src/opensbi/blob/35511bc6ee1c9c17b6a89b44c52e2044bb51b979/platform/generic/sophgo/sg2042.c):
//!   platform match for `sophgo,sg2042` and T-Head C9xx workarounds.

use fdt::node::FdtNode;

use crate::memory::{PhysAddrRange, pmp::PmpNapotRegion};
use crate::soc::Soc;
use crate::{Error, Result};

/// A Sophgo SG2042 SoC capability recognized from the device-tree root.
///
/// The type carries no MMIO state.
#[derive(Clone, Copy)]
pub struct SophgoSg2042Soc {
    _private: (),
}

impl SophgoSg2042Soc {
    /// Physical base address of the SG2042 ACLINT MSWI register block (`16 KiB`).
    ///
    /// Defined by Linux [SG2042 CPU Devicetree](https://github.com/torvalds/linux/blob/a3a8c25c59f8024eb70a460767ff0d7bcb213338/arch/riscv/boot/dts/sophgo/sg2042-cpus.dtsi#L2268-L2270)
    /// (`clint_mswi: interrupt-controller@7094000000`).
    pub const MSWI_REGION_BASE: u64 = 0x70_9400_0000;
    /// Byte length of the SG2042 ACLINT MSWI register block.
    ///
    /// Matches the `0x4000` span on Linux `sg2042-cpus.dtsi`'s `clint_mswi` node.
    pub const MSWI_REGION_SIZE: u64 = 0x4000;
    /// Physical base address covering all 16 SG2042 cluster MTIMER windows (`1 MiB`).
    ///
    /// Pinned per Linux [SG2042 CPU Devicetree](https://github.com/torvalds/linux/blob/a3a8c25c59f8024eb70a460767ff0d7bcb213338/arch/riscv/boot/dts/sophgo/sg2042-cpus.dtsi)
    /// and [OpenSBI `sg2042.c`](https://github.com/riscv-software-src/opensbi/blob/35511bc6ee1c9c17b6a89b44c52e2044bb51b979/platform/generic/sophgo/sg2042.c#L20-L46).
    pub const MTIMER_REGION_BASE: u64 = 0x70_ac00_0000;
    /// Byte length of the coalesced SG2042 ACLINT MTIMER region.
    ///
    /// Covers all 16 `0x10000`-byte cluster windows (`16 * 0x10000 = 0x100000`)
    /// as registered in [OpenSBI `sg2042.c`](https://github.com/riscv-software-src/opensbi/blob/35511bc6ee1c9c17b6a89b44c52e2044bb51b979/platform/generic/sophgo/sg2042.c#L20-L46).
    pub const MTIMER_REGION_SIZE: u64 = 0x10_0000;

    /// Returns the M-mode-only NAPOT deny regions isolating SG2042 ACLINT MMIO.
    ///
    /// Always pins the SoC MSWI (`0x70_9400_0000`, `16 KiB`) and MTIMER
    /// (`0x70_ac00_0000`, `1 MiB`) windows even when devicetree nodes are
    /// disabled or omitted, and rejects enabled devicetree windows that fall
    /// outside those hardware bounds.
    pub fn aclint_pmp_deny_regions(
        &self,
        mswi_window: Option<PhysAddrRange>,
        mtimer_windows: &[PhysAddrRange],
    ) -> Result<[PmpNapotRegion; 2]> {
        let mswi = match mswi_window {
            Some(window) => PmpNapotRegion::coalesce_containing(
                Self::MSWI_REGION_BASE,
                Self::MSWI_REGION_SIZE,
                &[window],
            ),
            None => PmpNapotRegion::new(Self::MSWI_REGION_BASE, Self::MSWI_REGION_SIZE),
        }
        .ok_or(Error::InvalidArgs)?;

        let mtimer = if mtimer_windows.is_empty() {
            PmpNapotRegion::new(Self::MTIMER_REGION_BASE, Self::MTIMER_REGION_SIZE)
        } else {
            PmpNapotRegion::coalesce_containing(
                Self::MTIMER_REGION_BASE,
                Self::MTIMER_REGION_SIZE,
                mtimer_windows,
            )
        }
        .ok_or(Error::InvalidArgs)?;

        Ok([mswi, mtimer])
    }
}

impl Soc for SophgoSg2042Soc {
    fn from_root(root: FdtNode<'_, '_>) -> Result<Option<Self>> {
        Ok((cfg!(target_arch = "riscv64") && matches_root(root)).then_some(Self { _private: () }))
    }
}

fn matches_root(root: FdtNode<'_, '_>) -> bool {
    crate::node_is_enabled(root)
        && root
            .compatible()
            .is_some_and(|values| values.all().any(|compatible| compatible == "sophgo,sg2042"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use fdt::Fdt;

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_be_bytes());
    }

    fn push_prop(buf: &mut Vec<u8>, nameoff: u32, value: &[u8]) {
        push_u32(buf, 3);
        push_u32(buf, value.len() as u32);
        push_u32(buf, nameoff);
        buf.extend_from_slice(value);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn build_root_fdt(compatible: Option<&[u8]>, status: Option<&[u8]>) -> Vec<u8> {
        let strings = b"compatible\0status\0";
        let mut dt_struct = Vec::new();
        push_u32(&mut dt_struct, 1);
        push_u32(&mut dt_struct, 0);
        if let Some(value) = compatible {
            push_prop(&mut dt_struct, 0, value);
        }
        if let Some(value) = status {
            push_prop(&mut dt_struct, 11, value);
        }
        push_u32(&mut dt_struct, 2);
        push_u32(&mut dt_struct, 9);

        let off_mem_rsvmap = 40u32;
        let off_dt_struct = 56u32;
        let size_dt_struct = dt_struct.len() as u32;
        let off_dt_strings = off_dt_struct + size_dt_struct;
        let size_dt_strings = strings.len() as u32;
        let totalsize = off_dt_strings + size_dt_strings;

        let mut fdt = Vec::with_capacity(totalsize as usize);
        push_u32(&mut fdt, 0xd00d_feed);
        push_u32(&mut fdt, totalsize);
        push_u32(&mut fdt, off_dt_struct);
        push_u32(&mut fdt, off_dt_strings);
        push_u32(&mut fdt, off_mem_rsvmap);
        push_u32(&mut fdt, 17);
        push_u32(&mut fdt, 16);
        push_u32(&mut fdt, 0);
        push_u32(&mut fdt, size_dt_strings);
        push_u32(&mut fdt, size_dt_struct);
        fdt.extend_from_slice(&[0u8; 16]);
        fdt.extend_from_slice(&dt_struct);
        fdt.extend_from_slice(strings);
        fdt
    }

    #[test]
    fn matches_enabled_sg2042_and_pioneer_roots_only() {
        let cases = [
            (Some(b"sophgo,sg2042\0".as_slice()), None, true),
            (
                Some(b"milkv,pioneer\0sophgo,sg2042\0".as_slice()),
                Some(b"okay\0".as_slice()),
                true,
            ),
            (
                Some(b"sophgo,sg2042\0".as_slice()),
                Some(b"disabled\0".as_slice()),
                false,
            ),
            (Some(b"riscv-virtio\0".as_slice()), None, false),
            (None, None, false),
        ];

        for (compatible, status, expected) in cases {
            let blob = build_root_fdt(compatible, status);
            let fdt = Fdt::new(&blob).unwrap();
            let root = fdt.find_node("/").unwrap();
            assert_eq!(matches_root(root), expected);
            assert_eq!(
                SophgoSg2042Soc::from_root(root).unwrap().is_some(),
                expected && cfg!(target_arch = "riscv64")
            );
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn aclint_pmp_deny_regions_pin_and_validate_windows() {
        use crate::memory::PhysAddr;

        let soc = SophgoSg2042Soc { _private: () };
        let expected_mswi = PmpNapotRegion::new(SophgoSg2042Soc::MSWI_REGION_BASE, 0x4000).unwrap();
        let expected_mtimer =
            PmpNapotRegion::new(SophgoSg2042Soc::MTIMER_REGION_BASE, 0x10_0000).unwrap();

        let valid_mswi =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_9400_0000), 0x4000).unwrap();
        let valid_mtimer0 =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_ac00_4000), 0xc000).unwrap();
        let valid_mtimer15 =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_ac0f_4000), 0xc000).unwrap();

        assert_eq!(
            soc.aclint_pmp_deny_regions(Some(valid_mswi), &[valid_mtimer0, valid_mtimer15]),
            Ok([expected_mswi, expected_mtimer])
        );
        assert_eq!(
            soc.aclint_pmp_deny_regions(None, &[valid_mtimer0, valid_mtimer15]),
            Ok([expected_mswi, expected_mtimer])
        );
        assert_eq!(
            soc.aclint_pmp_deny_regions(None, &[]),
            Ok([expected_mswi, expected_mtimer])
        );

        let outside_mswi =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_9400_4000), 0x4000).unwrap();
        let outside_mtimer =
            PhysAddrRange::from_start_len(PhysAddr::new(0x70_ac10_0000), 0x4000).unwrap();
        assert_eq!(
            soc.aclint_pmp_deny_regions(Some(outside_mswi), &[valid_mtimer0]),
            Err(Error::InvalidArgs)
        );
        assert_eq!(
            soc.aclint_pmp_deny_regions(Some(valid_mswi), &[outside_mtimer]),
            Err(Error::InvalidArgs)
        );
    }
}
