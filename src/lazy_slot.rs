#[derive(Clone, Debug)]
pub(crate) struct LazySlot<T> {
    value: Option<T>,
    loads: u64,
    hits: u64,
}

impl<T> LazySlot<T> {
    pub(crate) fn new() -> Self {
        Self {
            value: None,
            loads: 0,
            hits: 0,
        }
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.value.is_some()
    }

    #[cfg(test)]
    pub(crate) fn get(&self) -> Option<&T> {
        self.value.as_ref()
    }

    pub(crate) fn get_or_init(&mut self, init: impl FnOnce() -> T) -> &T {
        if self.value.is_none() {
            self.value = Some(init());
            self.loads = self.loads.wrapping_add(1);
        } else {
            self.hits = self.hits.wrapping_add(1);
        }
        self.value
            .as_ref()
            .expect("lazy slot is initialized before returning a reference")
    }

    #[cfg(test)]
    pub(crate) fn load_count(&self) -> u64 {
        self.loads
    }

    #[cfg(test)]
    pub(crate) fn hit_count(&self) -> u64 {
        self.hits
    }
}

#[cfg(test)]
mod tests {
    use super::LazySlot;
    use std::sync::Arc;

    #[test]
    fn lazy_slot_starts_unloaded_then_reuses_initialized_value() {
        let mut slot: LazySlot<Arc<[u32]>> = LazySlot::new();
        assert!(!slot.is_loaded());
        assert!(slot.get().is_none());
        let first = Arc::clone(slot.get_or_init(|| Arc::from([1u32, 2, 3])));
        assert!(slot.is_loaded());
        assert_eq!(slot.load_count(), 1);
        let second = Arc::clone(slot.get_or_init(|| Arc::from([9u32])));
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(slot.load_count(), 1);
        assert_eq!(slot.hit_count(), 1);
        assert_eq!(second.as_ref(), &[1, 2, 3]);
    }
}
