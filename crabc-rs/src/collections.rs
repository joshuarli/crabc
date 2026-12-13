//! Typed search and context-aware sorting operations.
//!
//! These operations are the native counterparts to the legacy `bsearch` and
//! `qsort_r` exports.  They operate on Rust slices and values, so the
//! comparator cannot observe untyped byte pointers and no C `errno` or
//! allocator contract is involved.

use core::cmp::Ordering;

/// A zero-sized namespace for search operations over borrowed slices.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Search;

impl Search {
    /// Returns the index of an element equivalent to `key` using binary
    /// search, or `None` when the ordered slice has no match.
    #[must_use]
    pub fn binary<T, F>(slice: &[T], key: &T, mut compare: F) -> Option<usize>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        slice.binary_search_by(|element| compare(element, key)).ok()
    }

    /// Descriptive alias for [`Self::binary`].
    #[must_use]
    pub fn binary_search<T, F>(slice: &[T], key: &T, compare: F) -> Option<usize>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        Self::binary(slice, key, compare)
    }

    /// Returns the standard `Result` form of [`Self::binary`], retaining the
    /// insertion point for a missing key.
    pub fn binary_search_by<T, F>(slice: &[T], key: &T, mut compare: F) -> Result<usize, usize>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        slice.binary_search_by(|element| compare(element, key))
    }

    /// Returns a borrowed binary-search match.
    #[must_use]
    pub fn binary_find<'a, T, F>(slice: &'a [T], key: &T, compare: F) -> Option<&'a T>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        Self::binary(slice, key, compare).map(|index| &slice[index])
    }

    /// Names the binary operation after the C function it replaces.
    #[must_use]
    pub fn bsearch<T, F>(slice: &[T], key: &T, compare: F) -> Option<usize>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        Self::binary(slice, key, compare)
    }
}

/// A zero-sized namespace for unstable sorting with explicit callback state.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct CallbackSort;

impl CallbackSort {
    /// Sorts `values` in place with an explicit mutable comparator context.
    ///
    /// The ordering is intentionally unstable, matching the useful contract
    /// of `qsort_r`: equal elements have no preserved relative-order promise.
    pub fn unstable<T, Context, F>(values: &mut [T], context: &mut Context, mut compare: F)
    where
        F: FnMut(&mut Context, &T, &T) -> Ordering,
    {
        values.sort_unstable_by(|left, right| compare(context, left, right));
    }

    /// Descriptive alias for [`Self::unstable`].
    pub fn sort_unstable_with<T, Context, F>(values: &mut [T], context: &mut Context, compare: F)
    where
        F: FnMut(&mut Context, &T, &T) -> Ordering,
    {
        Self::unstable(values, context, compare);
    }

    /// Standard-library-shaped spelling for context-aware unstable sorting.
    pub fn sort_unstable<T, Context, F>(values: &mut [T], context: &mut Context, compare: F)
    where
        F: FnMut(&mut Context, &T, &T) -> Ordering,
    {
        Self::unstable(values, context, compare);
    }

    /// Alias using the standard slice operation's naming.
    pub fn sort_unstable_by_context<T, Context, F>(
        values: &mut [T],
        context: &mut Context,
        compare: F,
    ) where
        F: FnMut(&mut Context, &T, &T) -> Ordering,
    {
        Self::unstable(values, context, compare);
    }
}

/// Free-function spelling for context-aware unstable sorting.
pub fn sort_unstable_with_context<T, Context, F>(
    values: &mut [T],
    context: &mut Context,
    compare: F,
) where
    F: FnMut(&mut Context, &T, &T) -> Ordering,
{
    CallbackSort::unstable(values, context, compare);
}

#[cfg(test)]
mod tests {
    use core::cmp::Ordering;

    use super::{CallbackSort, Search};

    #[test]
    fn binary_search_keeps_comparator_order_explicit() {
        let values = [1, 3, 5, 7, 9];
        assert_eq!(
            Search::binary(&values, &5, |left, right| left.cmp(right)),
            Some(2)
        );
        assert_eq!(
            Search::bsearch(&values, &4, |left, right| left.cmp(right)),
            None
        );
    }

    #[test]
    fn context_sort_can_change_comparison_without_global_state() {
        let mut values = [1, 4, 2, 3];
        let mut descending = true;
        CallbackSort::unstable(&mut values, &mut descending, |reverse, left, right| {
            if *reverse {
                right.cmp(left)
            } else {
                left.cmp(right)
            }
        });
        assert_eq!(values, [4, 3, 2, 1]);
        descending = false;
        CallbackSort::unstable(&mut values, &mut descending, |reverse, left, right| {
            if *reverse {
                right.cmp(left)
            } else {
                left.cmp(right)
            }
        });
        assert_eq!(values, [1, 2, 3, 4]);
    }

    #[test]
    fn comparator_context_can_accumulate_observations() {
        let mut values = [3, 1, 2];
        let mut calls = 0usize;
        CallbackSort::unstable(&mut values, &mut calls, |calls, left, right| {
            *calls += 1;
            left.cmp(right)
        });
        assert!(calls > 0);
        assert_eq!(values, [1, 2, 3]);
        assert_eq!(Ordering::Less, 1.cmp(&2));
    }
}
