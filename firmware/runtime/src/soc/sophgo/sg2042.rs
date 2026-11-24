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

use crate::Result;
use crate::soc::Soc;

/// A Sophgo SG2042 SoC capability recognized from the device-tree root.
///
/// The type carries no MMIO state.
#[derive(Clone, Copy)]
pub struct SophgoSg2042Soc {
    _private: (),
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
}
