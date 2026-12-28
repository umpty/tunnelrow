//! Room for what waits, in bytes. A server or a process that sends faster than somebody reads costs a fixed amount of
//! memory and no more.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone)]
pub(crate) struct Backlog {
    used: Arc<AtomicUsize>,
    most: usize,
}

/// A place in it. It is free again when this is dropped.
#[derive(Debug)]
pub(crate) struct Place {
    used: Arc<AtomicUsize>,
    cost: usize,
}

impl Backlog {
    pub(crate) fn new(most: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            most,
        }
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// `None` when there is no room.
    pub(crate) fn take(&self, cost: usize) -> Option<Place> {
        let more = |used: usize| used.checked_add(cost).filter(|sum| *sum <= self.most);
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, more)
            .ok()?;
        Some(Place {
            used: Arc::clone(&self.used),
            cost,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.used.fetch_sub(self.cost, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_no_more_room_than_there_is() {
        let backlog = Backlog::new(100);
        let first = backlog.take(60).unwrap();
        assert!(backlog.take(41).is_none() && backlog.take(usize::MAX).is_none());
        let second = backlog.take(40).unwrap();
        assert!(backlog.take(1).is_none());
        drop(first);
        assert!(backlog.take(61).is_none());
        let _third = backlog.take(60).unwrap();
        drop(second);
        assert!(backlog.take(40).is_some());
    }
}
