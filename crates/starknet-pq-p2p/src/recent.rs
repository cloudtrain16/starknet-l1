//! A bounded set that forgets its oldest entries: the pure caches of design §5.2
//! (`invalid_signatures`, `invalid_blocks`, `known_inventory`).

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// Keeps the `capacity` most recently inserted values.
#[derive(Debug)]
pub struct RecentSet<T> {
    order: VecDeque<T>,
    members: HashSet<T>,
    capacity: usize,
}

impl<T: Copy + Eq + Hash> RecentSet<T> {
    /// A set that holds at most `capacity` values; zero means it keeps nothing.
    pub fn new(capacity: usize) -> Self {
        Self {
            order: VecDeque::new(),
            members: HashSet::new(),
            capacity,
        }
    }

    /// Inserts `value`, dropping the oldest value if the set is full. Returns `false` if it was
    /// already present (its age is then unchanged).
    pub fn insert(&mut self, value: T) -> bool {
        if self.capacity == 0 || !self.members.insert(value) {
            return false;
        }
        self.order.push_back(value);
        if self.order.len() > self.capacity {
            let oldest = self.order.pop_front().expect("len > capacity >= 1");
            self.members.remove(&oldest);
        }
        true
    }

    pub fn contains(&self, value: &T) -> bool {
        self.members.contains(value)
    }

    pub fn remove(&mut self, value: &T) -> bool {
        if !self.members.remove(value) {
            return false;
        }
        self.order.retain(|member| member != value);
        true
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_newest_values() {
        let mut recent = RecentSet::new(2);
        assert!(recent.insert(1));
        assert!(recent.insert(2));
        assert!(!recent.insert(2));
        assert!(recent.insert(3));
        assert!(!recent.contains(&1));
        assert!(recent.contains(&2));
        assert!(recent.contains(&3));
        assert_eq!(recent.len(), 2);
    }

    #[test]
    fn zero_capacity_keeps_nothing() {
        let mut recent = RecentSet::new(0);
        assert!(!recent.insert(1));
        assert!(!recent.contains(&1));
        assert!(recent.is_empty());
    }

    #[test]
    fn remove_frees_a_slot() {
        let mut recent = RecentSet::new(2);
        recent.insert(1);
        recent.insert(2);
        assert!(recent.remove(&1));
        assert!(!recent.remove(&1));
        recent.insert(3);
        assert!(recent.contains(&2));
        assert!(recent.contains(&3));
        assert_eq!(recent.len(), 2);
    }
}
