//! How much of a kind of record a network keeps in memory (`docs/design/links.md`, "What a
//! network records"): every one, the newest few, or none. One type for the four kinds of
//! record, each in its own unit: a link's capture (packets), the frame log (records), the
//! journal (entries) and a device's output (bytes).

/// How much of a kind of record is kept: [`All`](Keep::All), the newest `n`
/// ([`Newest`](Keep::Newest), a ring: the oldest go as new ones come), or
/// [`Nothing`](Keep::Nothing). A record not kept is still counted, so a reader can tell what
/// it missed; keeping nothing builds nothing.
///
/// ```
/// # use wasmnet_core::Keep;
/// assert_eq!(Keep::default(), Keep::All);
/// assert_eq!(Keep::from(4096u32), Keep::Newest(4096));
/// assert_eq!(Keep::Newest(3).limit(), Some(3));
/// assert_eq!(Keep::Nothing.limit(), Some(0));
/// assert_eq!(Keep::All.limit(), None);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Keep {
    /// Every record (the default: what a network kept before the bounds).
    #[default]
    All,
    /// The newest this many; the oldest are dropped as new ones come.
    Newest(u64),
    /// None: each record is counted and nothing of it is built or kept. Set while a network
    /// runs, the frame log, the journal and the output drop what they kept (their records keep
    /// an index, and what is kept is a run of consecutive ones); a capture keeps the packets it
    /// took and takes no more until it is set again (its statistics count the gap).
    Nothing,
}

impl Keep {
    /// The most kept: `None` for [`All`](Keep::All), 0 for [`Nothing`](Keep::Nothing).
    pub const fn limit(self) -> Option<u64> {
        match self {
            Keep::All => None,
            Keep::Newest(n) => Some(n),
            Keep::Nothing => Some(0),
        }
    }

    /// Whether nothing is kept ([`Nothing`](Keep::Nothing), or the newest 0).
    pub const fn is_nothing(self) -> bool {
        matches!(self.limit(), Some(0))
    }

    /// Whether this keeps fewer than every record.
    pub const fn is_bounded(self) -> bool {
        !matches!(self, Keep::All)
    }

    /// Whether `len` records kept are more than this keeps: what an indexed record (the frame
    /// log, the journal, the output) trims when a record comes or the bound changes, so that
    /// what it keeps stays a run of consecutive indices ([`Nothing`](Keep::Nothing) keeps none).
    pub(crate) fn over(self, len: usize) -> bool {
        self.limit()
            .is_some_and(|n| u64::try_from(len).unwrap_or(u64::MAX) > n)
    }
}

/// The newest `n`.
impl From<u32> for Keep {
    fn from(n: u32) -> Self {
        Keep::Newest(u64::from(n))
    }
}
