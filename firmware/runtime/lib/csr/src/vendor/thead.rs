//! T-Head vendor CSRs.
//!
//! # References
//!
//! - [OpenSBI T-Head C9xx CSR encodings](https://github.com/riscv-software-src/opensbi/blob/35511bc6ee1c9c17b6a89b44c52e2044bb51b979/platform/generic/include/thead/c9xx_encoding.h#L14-L16):
//!   `mcounterwen` (`0x7c9`), `mcounterinten` (`0x7ca`), and `mcounterof` (`0x7cb`).
//! - [OpenSBI T-Head C9xx PMU driver](https://github.com/riscv-software-src/opensbi/blob/35511bc6ee1c9c17b6a89b44c52e2044bb51b979/platform/generic/thead/thead_c9xx_pmu.c):
//!   counter write-enable, interrupt-enable, and overflow-clear programming sequence.

/// T-Head machine-level CSRs.
///
/// Cache and coherency CSR identities follow [OpenSBI's T-Head header], and
/// the cache-operation encoding follows [OpenSBI's reset restore]. Detailed
/// bit layouts vary across T-Head implementations, so full snapshots preserve
/// implementation-defined bits without assuming one core's field meanings.
///
/// [OpenSBI's T-Head header]: https://github.com/YuzukiHD/opensbi/blob/c1ea219a901ff309e88e99c4b4e66ef9a55548de/platform/generic/include/thead/c9xx_encoding.h
/// [OpenSBI's reset restore]: https://github.com/riscv-software-src/opensbi/blob/3593a5facc4c6938b90429a6973ba9ee21fc5899/platform/generic/allwinner/sun20i-d1.c
pub mod machine {
    use crate::macros::csr;
    use crate::machine::FeatureState;
    use crate::values::counter::HardwareCounter;

    csr! {
        /// T-Head extended status register (`mxstatus`).
        ///
        /// Xuantie OpenC910 hardware source code defines this CSR number as
        /// `0x7c0`:
        /// <https://github.com/XUANTIE-RV/openc910/blob/b91c90914c19f114d35c8f6b73408eb241ed847c/C910_RTL_FACTORY/gen_rtl/cp0/rtl/ct_cp0_iui.v#L615>.
        ExtendedStatus { 0x7c0, r }
            /// Machine acceleration execution environment (`MAEE`).
            MAEE[21] { rw: FeatureState }
        /// T-Head machine counter write-enable register (`mcounterwen`, `0x7c9`).
        CounterWriteEnable { 0x7c9, r }
        /// T-Head machine counter interrupt-enable register (`mcounterinten`, `0x7ca`).
        CounterInterruptEnable { 0x7ca, r }
        /// T-Head machine counter overflow register (`mcounterof`, `0x7cb`).
        CounterOverflow { 0x7cb, r }
    }

    /// Sets all bits in `mask` in machine CSR `CSR`.
    ///
    /// # Safety
    ///
    /// Execute in M-mode on a hart implementing `CSR`, while the caller owns the
    /// affected bits of that CSR.
    #[inline]
    unsafe fn set_csr_mask<const CSR: u16>(mask: usize) {
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        // SAFETY: The caller ensures this hart implements `CSR` in M-mode and owns `mask` bits.
        unsafe {
            core::arch::asm!(
                "csrs {csr}, {mask}",
                csr = const CSR,
                mask = in(reg) mask,
                options(nostack),
            );
        }
        #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
        {
            let _ = mask;
            unimplemented!("CSR access requires RISC-V");
        }
    }

    /// Clears all bits in `mask` in machine CSR `CSR`.
    ///
    /// # Safety
    ///
    /// Execute in M-mode on a hart implementing `CSR`, while the caller owns the
    /// affected bits of that CSR.
    #[inline]
    unsafe fn clear_csr_mask<const CSR: u16>(mask: usize) {
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        // SAFETY: The caller ensures this hart implements `CSR` in M-mode and owns `mask` bits.
        unsafe {
            core::arch::asm!(
                "csrc {csr}, {mask}",
                csr = const CSR,
                mask = in(reg) mask,
                options(nostack),
            );
        }
        #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
        {
            let _ = mask;
            unimplemented!("CSR access requires RISC-V");
        }
    }

    /// Writes zero to the entire machine CSR `CSR`.
    ///
    /// # Safety
    ///
    /// Execute in M-mode on a hart implementing `CSR`, while the caller owns the
    /// entire state of that register.
    #[inline]
    unsafe fn clear_csr<const CSR: u16>() {
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        // SAFETY: The caller ensures the current hart implements `CSR` and owns the state.
        unsafe {
            core::arch::asm!("csrw {csr}, zero", csr = const CSR, options(nostack));
        }
        #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
        unimplemented!("CSR access requires RISC-V");
    }

    impl CounterWriteEnable {
        /// Enables supervisor counter write access so `scounterof` observes overflows.
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterwen` (`0x7c9`), and coordinate counter ownership.
        pub unsafe fn set_counter(counter: HardwareCounter) {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and counter ownership.
            unsafe { set_csr_mask::<{ Self::NUMBER }>(1usize << counter.index()) };
        }
    }

    impl CounterInterruptEnable {
        /// Enables the overflow interrupt bit for `counter`.
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterinten` (`0x7ca`), and coordinate counter ownership.
        pub unsafe fn enable_counter(counter: HardwareCounter) {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and counter ownership.
            unsafe { set_csr_mask::<{ Self::NUMBER }>(1usize << counter.index()) };
        }

        /// Disables the overflow interrupt bit for `counter`.
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterinten` (`0x7ca`), and coordinate counter ownership.
        pub unsafe fn disable_counter(counter: HardwareCounter) {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and counter ownership.
            unsafe { clear_csr_mask::<{ Self::NUMBER }>(1usize << counter.index()) };
        }

        /// Disables all counter overflow interrupts in `mcounterinten` (`0x7ca`).
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterinten` (`0x7ca`), while this hart owns its PMU state.
        pub unsafe fn clear_all() {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and hart ownership.
            unsafe { clear_csr::<{ Self::NUMBER }>() };
        }
    }

    impl CounterOverflow {
        /// Clears the sticky overflow flag for `counter`.
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterof` (`0x7cb`), and coordinate counter ownership.
        pub unsafe fn clear_counter(counter: HardwareCounter) {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and counter ownership.
            unsafe { clear_csr_mask::<{ Self::NUMBER }>(1usize << counter.index()) };
        }

        /// Clears all sticky counter overflow flags in `mcounterof` (`0x7cb`).
        ///
        /// # Safety
        ///
        /// Execute on the current hart in M-mode on a T-Head core that implements
        /// `mcounterof` (`0x7cb`), while this hart owns its PMU state.
        pub unsafe fn clear_all() {
            // SAFETY: The caller satisfies T-Head PMU CSR availability and hart ownership.
            unsafe { clear_csr::<{ Self::NUMBER }>() };
        }
    }

    impl ExtendedStatus {
        /// Clears MAEE with one CSRRC operation, preserving other fields.
        ///
        /// # Safety
        ///
        /// Execute in M-mode on a T-Head hart with `mxstatus`. Own translation
        /// setup, keep lower-mode translation inactive, and coordinate updates.
        #[inline]
        pub unsafe fn clear_maee() {
            #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
            // SAFETY: The caller owns translation setup and establishes access.
            unsafe {
                core::arch::asm!(
                    "csrc {csr}, {mask}",
                    csr = const Self::NUMBER,
                    mask = in(reg) MAEE::MASK,
                    options(nomem, nostack),
                );
            }
            #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
            unimplemented!("T-Head CSR access requires a RISC-V target");
        }

        /// Restores a complete `mxstatus` snapshot, including implementation bits.
        ///
        /// # Safety
        ///
        /// Use a snapshot valid for this T-Head implementation in M-mode.
        /// Preserve the live execution, translation, cache and interrupt context
        /// and coordinate other users of this hart's configuration.
        #[inline]
        pub unsafe fn restore(snapshot: Self) {
            // SAFETY: The caller establishes the complete snapshot's validity.
            unsafe { crate::value::write::<{ Self::NUMBER }>(snapshot.0) };
        }
    }

    csr! {
        /// Machine cache configuration (`mhcr`).
        CacheControl { 0x7c1, r,
            /// # Safety
            ///
            /// Execute in M-mode on a T-Head hart with a valid saved
            /// configuration. Coordinate cache transitions and preserve
            /// implementation-defined bits.
            unsafe w
        }
        /// Machine cache configuration register two (`mccr2`).
        L2Control { 0x7c3, r,
            /// # Safety
            ///
            /// Restore a snapshot valid for this T-Head implementation with
            /// cache and coherency state already prepared. Coordinate
            /// conflicting configuration.
            unsafe w
        }
        /// Machine implicit-operation configuration (`mhint`).
        Hint { 0x7c5, r,
            /// # Safety
            ///
            /// Restore a snapshot valid for this T-Head implementation in
            /// M-mode and coordinate other users of the current hart's
            /// configuration.
            unsafe w
        }
        /// Machine cache-operation command port (`mcor`).
        CacheOperation { 0x7c2 }
        /// Machine snoop-control register (`msmpr`).
        SnoopControl { 0x7f3 }
    }

    impl CacheControl {
        /// Sets the supplied `mhcr` bits with CSRRS, retaining every other bit.
        ///
        /// # Safety
        ///
        /// Execute in M-mode on a T-Head hart. Permit the selected cache
        /// transitions and coordinate other users of this hart's cache
        /// configuration.
        #[inline]
        pub unsafe fn set_bits(mask: usize) {
            #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
            // SAFETY: The caller establishes access and cache-transition validity.
            unsafe {
                core::arch::asm!(
                    "csrs {csr}, {mask}",
                    csr = const Self::NUMBER,
                    mask = in(reg) mask,
                    options(nomem, nostack),
                );
            }
            #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
            {
                let _ = mask;
                unimplemented!("T-Head CSR access requires a RISC-V target");
            }
        }
    }

    impl CacheOperation {
        /// Invalidates caches and branch-prediction state during reset restore.
        pub const INVALIDATE_ALL: usize = 0x70013;
    }

    impl SnoopControl {
        /// Enables multi-core cache snoop coherency.
        pub const ENABLE: usize = 1;
    }
}

#[cfg(test)]
mod tests {
    use super::machine::*;

    #[test]
    fn thead_pmu_csr_numbers_match_architecture() {
        assert_eq!(ExtendedStatus::NUMBER, 0x7c0);
        assert_eq!(CounterWriteEnable::NUMBER, 0x7c9);
        assert_eq!(CounterInterruptEnable::NUMBER, 0x7ca);
        assert_eq!(CounterOverflow::NUMBER, 0x7cb);
    }
}
