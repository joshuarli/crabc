pub(super) struct WorkerStackGeometry {
    pub(super) guard_size: usize,
    pub(super) stack_size: usize,
    pub(super) tls_size: usize,
    pub(super) mapping_size: usize,
}

impl WorkerStackGeometry {
    pub(super) fn new(page_size: usize, guard: usize, stack: usize, tls: usize, control: usize) -> Option<Self> {
        if page_size < 4096 || !page_size.is_power_of_two() || tls == 0 {
            return None;
        }
        let round = |value: usize| value.checked_add(page_size - 1).map(|value| value & !(page_size - 1));
        let guard_size = round(guard)?;
        let stack_size = round(stack)?;
        let tls_size = round(tls)?;
        let mapping_size = guard_size.checked_add(stack_size)?.checked_add(tls_size)?.checked_add(control)?;
        Some(Self { guard_size, stack_size, tls_size, mapping_size })
    }
}
