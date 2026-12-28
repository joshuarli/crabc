//! Fixed allocator policy. There are no ambient environment reads.

#[derive(Clone, Copy)]
pub(crate) enum Opt {
    ShowErrors,
    Verbose,
    PurgeDecommits,
    AllowLargeOsPages,
    ReserveHugeOsPages,
    ReserveOsMemory,
    PurgeDelay,
    DisallowOsAlloc,
    ArenaReserve,
    ArenaPurgeMult,
    DisallowArenaAlloc,
    GuardedMin,
    GuardedMax,
    GuardedSampleRate,
    AllowThp,
    MinimalPurgeSize,
    ArenaMaxObjectSize,
    #[cfg(test)]
    Scavenger,
    PurgeHoles,
    PurgeHolesMinInterval,
    PurgeHolesLargeFloor,
    PurgeHolesLargeFloorEpochs,
}

impl Opt {
    pub(crate) fn get(self) -> isize {
        match self {
            Self::ShowErrors => 0,
            Self::Verbose => 0,
            Self::PurgeDecommits => 1,
            Self::AllowLargeOsPages => 0,
            Self::ReserveHugeOsPages => 0,
            Self::ReserveOsMemory => 0,
            Self::PurgeDelay => 100,
            Self::DisallowOsAlloc => 0,
            Self::ArenaReserve => if cfg!(miri) { 8 << 20 } else { 1 << 30 },
            Self::ArenaPurgeMult => 1,
            Self::DisallowArenaAlloc => 0,
            Self::GuardedMin => 0,
            Self::GuardedMax => 1 << 30,
            Self::GuardedSampleRate => 0,
            Self::AllowThp => 0,
            Self::MinimalPurgeSize => 0,
            Self::ArenaMaxObjectSize => 2 << 30,
            #[cfg(test)]
            Self::Scavenger => 0,
            Self::PurgeHoles => 1,
            Self::PurgeHolesMinInterval => 100,
            Self::PurgeHolesLargeFloor => 4 << 20,
            Self::PurgeHolesLargeFloorEpochs => 256,
        }
    }

    pub(crate) fn is_on(self) -> bool {
        self.get() != 0
    }

    pub(crate) fn amount(self) -> usize {
        self.get().max(0) as usize
    }
}
