//! Budget gate.
//!
//! From the Flick whitepaper, §13:
//!
//! > The gate at step~3 makes $s \le B$ an invariant the agent cannot
//! > violate, which is the property that makes it safe to grant an
//! > autonomous process a wallet at all.
//!
//! This module is the concrete implementation of that invariant. It is
//! deliberately small and easy to audit: there is exactly one piece of
//! mutable state (the accumulator `s`), one ceiling (`B`), and three
//! operations (reserve, commit, refund). Anything more clever would be
//! a hazard.

use alloy::primitives::U256;
use parking_lot::Mutex;
use std::sync::Arc;

use crate::error::{Error, Result};

/// A cumulative-spend gate, shared by every component of the agent that
/// can issue a paid request (Guard, Audit, Watch).
///
/// The contract is *reserve-then-commit*, not *spend-and-hope*:
///
/// 1. Before issuing a paid request, the caller asks for a
///    [`BudgetReservation`] with [`Budget::reserve`]. If granted, the
///    spend is *tentatively* charged against `s` so concurrent
///    reservations cannot double-count.
/// 2. If the request succeeds and settlement is final, the caller
///    consumes the reservation with [`BudgetReservation::commit`]. The
///    spend stays charged.
/// 3. If the request fails *before* settlement (HTTP error, malformed
///    challenge, signer rejection), the caller drops the reservation
///    and the tentative spend is refunded — see [`Drop`] on
///    [`BudgetReservation`].
///
/// This is the pattern that lets us be honest about "the agent did not
/// spend that money" in the error path: a failed reservation, dropped
/// uncommitted, leaves the accumulator exactly as it was.
#[derive(Debug, Clone)]
pub struct Budget {
    inner: Arc<BudgetInner>,
}

#[derive(Debug)]
struct BudgetInner {
    /// Cumulative *committed* spend.
    spent: Mutex<U256>,
    /// Reserved-but-not-yet-committed spend. Always added to `spent`
    /// when evaluating the gate.
    reserved: Mutex<U256>,
    /// Ceiling `B`. Immutable for the lifetime of the budget.
    ceiling: U256,
    /// Optional per-request ceiling. `None` means "no per-call limit".
    per_request_ceiling: Option<U256>,
}

impl Budget {
    /// Build a budget with the given cumulative ceiling, in the smallest
    /// unit of the settlement asset (e.g. micro-USDC).
    pub fn new(ceiling: U256) -> Self {
        Budget {
            inner: Arc::new(BudgetInner {
                spent: Mutex::new(U256::ZERO),
                reserved: Mutex::new(U256::ZERO),
                ceiling,
                per_request_ceiling: None,
            }),
        }
    }

    /// Set a per-request ceiling. Any single call quoted above this
    /// returns [`Error::PriceTooHigh`] regardless of remaining budget.
    /// Useful to bound the worst-case loss to a misconfigured endpoint.
    ///
    /// Consumes and rebuilds the budget; intended to be called on
    /// construction, before the budget is shared with the client.
    pub fn with_per_request_ceiling(self, ceiling: U256) -> Self {
        Budget {
            inner: Arc::new(BudgetInner {
                spent: Mutex::new(*self.inner.spent.lock()),
                reserved: Mutex::new(*self.inner.reserved.lock()),
                ceiling: self.inner.ceiling,
                per_request_ceiling: Some(ceiling),
            }),
        }
    }

    /// Cumulative ceiling `B`.
    pub fn ceiling(&self) -> U256 {
        self.inner.ceiling
    }

    /// Cumulative committed spend `s`.
    pub fn spent(&self) -> U256 {
        *self.inner.spent.lock()
    }

    /// Currently reserved but not yet committed.
    pub fn reserved(&self) -> U256 {
        *self.inner.reserved.lock()
    }

    /// Remaining headroom: `B - (s + reserved)`. Saturates at zero.
    pub fn remaining(&self) -> U256 {
        let s = self.spent();
        let r = self.reserved();
        self.inner
            .ceiling
            .saturating_sub(s.saturating_add(r))
    }

    /// Try to reserve `price` against the budget.
    ///
    /// Returns [`Error::PriceTooHigh`] if a per-request ceiling is set
    /// and exceeded; returns [`Error::BudgetExceeded`] if the cumulative
    /// gate would be violated. On success, returns a [`BudgetReservation`]
    /// the caller must explicitly [`commit`](BudgetReservation::commit)
    /// after settlement is final.
    pub fn reserve(&self, price: U256) -> Result<BudgetReservation> {
        if let Some(per) = self.inner.per_request_ceiling {
            if price > per {
                return Err(Error::PriceTooHigh {
                    price,
                    ceiling: per,
                });
            }
        }

        let mut spent = self.inner.spent.lock();
        let mut reserved = self.inner.reserved.lock();
        let projected = spent.saturating_add(*reserved).saturating_add(price);
        if projected > self.inner.ceiling {
            return Err(Error::BudgetExceeded {
                already_spent: *spent,
                requested: price,
                budget: self.inner.ceiling,
            });
        }
        *reserved = reserved.saturating_add(price);
        // Touch spent so the lock-ordering pattern (spent then reserved)
        // is symmetric with the commit path and easy to audit.
        let _ = &mut *spent;
        drop(spent);
        drop(reserved);

        Ok(BudgetReservation {
            budget: self.clone(),
            price,
            committed: false,
        })
    }
}

/// A tentative charge against the budget. Drop without calling
/// [`Self::commit`] to refund.
#[derive(Debug)]
pub struct BudgetReservation {
    budget: Budget,
    price: U256,
    committed: bool,
}

impl BudgetReservation {
    /// The price this reservation holds.
    pub fn price(&self) -> U256 {
        self.price
    }

    /// Convert the reservation into a permanent charge. Call exactly
    /// once after settlement is final.
    pub fn commit(mut self) {
        let mut spent = self.budget.inner.spent.lock();
        let mut reserved = self.budget.inner.reserved.lock();
        *spent = spent.saturating_add(self.price);
        *reserved = reserved.saturating_sub(self.price);
        self.committed = true;
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if !self.committed {
            // Refund: the request never settled, so the tentative
            // charge must not show up in the accumulator.
            let mut reserved = self.budget.inner.reserved.lock();
            *reserved = reserved.saturating_sub(self.price);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(n: u64) -> U256 {
        U256::from(n)
    }

    #[test]
    fn reservation_commits_to_spent() {
        let b = Budget::new(u(100));
        let r = b.reserve(u(30)).unwrap();
        assert_eq!(b.spent(), u(0));
        assert_eq!(b.reserved(), u(30));
        r.commit();
        assert_eq!(b.spent(), u(30));
        assert_eq!(b.reserved(), u(0));
    }

    #[test]
    fn dropped_reservation_refunds() {
        let b = Budget::new(u(100));
        {
            let _r = b.reserve(u(40)).unwrap();
            assert_eq!(b.reserved(), u(40));
        }
        assert_eq!(b.reserved(), u(0));
        assert_eq!(b.spent(), u(0));
    }

    #[test]
    fn cumulative_gate_blocks_overspend() {
        let b = Budget::new(u(100));
        b.reserve(u(70)).unwrap().commit();
        let err = b.reserve(u(40)).unwrap_err();
        assert!(matches!(err, Error::BudgetExceeded { .. }));
        assert_eq!(b.spent(), u(70));
    }

    #[test]
    fn per_request_ceiling_independent_of_budget() {
        let b = Budget::new(u(1_000)).with_per_request_ceiling(u(50));
        let err = b.reserve(u(60)).unwrap_err();
        assert!(matches!(err, Error::PriceTooHigh { .. }));
    }

    #[test]
    fn concurrent_reservations_cannot_double_count() {
        let b = Budget::new(u(100));
        let r1 = b.reserve(u(60)).unwrap();
        // Second reservation must see r1's tentative charge.
        let err = b.reserve(u(50)).unwrap_err();
        assert!(matches!(err, Error::BudgetExceeded { .. }));
        drop(r1);
        // After r1 is refunded, the second reservation succeeds.
        b.reserve(u(50)).unwrap().commit();
        assert_eq!(b.spent(), u(50));
    }
}
