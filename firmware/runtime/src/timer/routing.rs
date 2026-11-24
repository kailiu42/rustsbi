//! Pure routing and shared-counter validation for multi-node machine timers.

use alloc::{boxed::Box, vec::Vec};

use crate::{Error, Result, memory::PhysAddrRange};

/// Validated hart-to-timer routing and optional shared `mtime` owner index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimerGroupPlan {
    /// Timer node index assigned to each hart index (`0..hart_count`).
    pub hart_timer: Box<[usize]>,
    /// Index of the single timer node retaining ownership of a shared `mtime` window.
    pub shared_time_owner: Option<usize>,
}

/// Validates disjoint complete hart coverage and single-timebase `mtime` sharing.
///
/// Returns [`Error::InvalidArgs`] when `hart_count` or `node_count` is zero,
/// `node_times.len() != node_count`, any hart is uncovered or covered by more
/// than one node, or multiple nodes declare distinct `mtime` windows.
pub fn plan_timer_group<F>(
    hart_count: usize,
    node_count: usize,
    mut node_covers_hart_fn: F,
    node_times: &[Option<PhysAddrRange>],
) -> Result<TimerGroupPlan>
where
    F: FnMut(usize, usize) -> bool,
{
    if hart_count == 0 || node_count == 0 || node_times.len() != node_count {
        return Err(Error::InvalidArgs);
    }

    let mut routing = alloc::vec![None; hart_count];
    for node_idx in 0..node_count {
        for (hart_idx, slot) in routing.iter_mut().enumerate() {
            if node_covers_hart_fn(node_idx, hart_idx) && slot.replace(node_idx).is_some() {
                return Err(Error::InvalidArgs);
            }
        }
    }
    let hart_timer = routing
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::InvalidArgs)?
        .into_boxed_slice();

    let mut shared_time: Option<(usize, PhysAddrRange)> = None;
    for (node_idx, &time) in node_times.iter().enumerate() {
        let Some(window) = time else {
            continue;
        };
        match shared_time {
            None => shared_time = Some((node_idx, window)),
            Some((_, expected)) if expected == window => {}
            Some(_) => return Err(Error::InvalidArgs),
        }
    }

    Ok(TimerGroupPlan {
        hart_timer,
        shared_time_owner: shared_time.map(|(owner, _)| owner),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PhysAddr;

    fn mtime_window(base: usize) -> PhysAddrRange {
        PhysAddrRange::from_start_len(PhysAddr::new(base), size_of::<u64>()).unwrap()
    }

    #[test]
    fn single_node_covers_all_harts_with_mtime() {
        let times = [Some(mtime_window(0x0200_bff8))];
        let plan = plan_timer_group(4, 1, |node, hart| node == 0 && hart < 4, &times).unwrap();
        assert_eq!(&*plan.hart_timer, &[0, 0, 0, 0]);
        assert_eq!(plan.shared_time_owner, Some(0));
    }

    #[test]
    fn sg2042_sixteen_clusters_four_harts_each_without_mtime() {
        let times = [None; 16];
        let plan = plan_timer_group(64, 16, |node, hart| hart / 4 == node, &times).unwrap();
        assert_eq!(plan.shared_time_owner, None);
        for (hart, &node) in plan.hart_timer.iter().enumerate() {
            assert_eq!(node, hart / 4);
        }
    }

    #[test]
    fn multi_node_shared_identical_mtime_keeps_first_owner() {
        let shared = mtime_window(0x0200_bff8);
        let times = [None, Some(shared), Some(shared)];
        let plan = plan_timer_group(6, 3, |node, hart| hart / 2 == node, &times).unwrap();
        assert_eq!(&*plan.hart_timer, &[0, 0, 1, 1, 2, 2]);
        assert_eq!(plan.shared_time_owner, Some(1));
    }

    #[test]
    fn multi_node_distinct_mtime_windows_are_rejected() {
        let times = [
            Some(mtime_window(0x0200_bff8)),
            Some(mtime_window(0x0201_bff8)),
        ];
        let err = plan_timer_group(4, 2, |node, hart| hart / 2 == node, &times).unwrap_err();
        assert_eq!(err, Error::InvalidArgs);
    }

    #[test]
    fn duplicate_hart_coverage_is_rejected() {
        let times = [None, None];
        let err = plan_timer_group(4, 2, |node, hart| hart <= 2 && node <= 1, &times).unwrap_err();
        assert_eq!(err, Error::InvalidArgs);
    }

    #[test]
    fn missing_hart_coverage_is_rejected() {
        let times = [None, None];
        let err = plan_timer_group(4, 2, |node, hart| node == 0 && hart < 3, &times).unwrap_err();
        assert_eq!(err, Error::InvalidArgs);
    }

    #[test]
    fn zero_counts_and_mismatched_times_len_are_rejected() {
        assert_eq!(
            plan_timer_group(0, 1, |_, _| false, &[None]).unwrap_err(),
            Error::InvalidArgs
        );
        assert_eq!(
            plan_timer_group(1, 0, |_, _| false, &[]).unwrap_err(),
            Error::InvalidArgs
        );
        assert_eq!(
            plan_timer_group(2, 2, |node, hart| node == hart, &[None]).unwrap_err(),
            Error::InvalidArgs
        );
    }
}
