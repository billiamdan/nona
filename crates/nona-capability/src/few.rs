// SPDX-License-Identifier: MIT OR Apache-2.0

//! A short list that needs no allocation.

#[cfg(kani)]
pub(crate) mod proofs;

use core::fmt;

/// How many values, arguments or results a capability can have (`spec/04-descriptor.md`, section
/// 2.1).
pub const MOST_VALUES: usize = 4;

/// Up to [`MOST_VALUES`] of something, in their order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Few<T> {
    /// All that are there come first.
    items: [Option<T>; MOST_VALUES],
}

impl<T: Copy> Few<T> {
    /// None of them.
    pub const EMPTY: Self = Few {
        items: [None; MOST_VALUES],
    };

    /// These, or `None` if there are too many.
    pub fn new(items: &[T]) -> Option<Self> {
        let mut few = Self::EMPTY;
        items
            .iter()
            .try_for_each(|item| few.push(*item))
            .map(|()| few)
    }

    /// One more behind the others, or `None` if there is no place.
    pub(crate) fn push(&mut self, item: T) -> Option<()> {
        *self.items.iter_mut().find(|place| place.is_none())? = Some(item);
        Some(())
    }

    /// One after the other.
    pub fn iter(&self) -> impl Iterator<Item = T> + Clone + '_ {
        self.items.iter().copied().map_while(|item| item)
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.first().is_none()
    }

    /// The first one. Most capabilities have a single value.
    pub fn first(&self) -> Option<T> {
        self.get(0)
    }

    /// The one at this place, counted from 0.
    pub fn get(&self, place: usize) -> Option<T> {
        self.items.get(place).copied().flatten()
    }
}

impl<T: Copy> Default for Few<T> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<T: Copy + fmt::Debug> fmt::Debug for Few<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}
