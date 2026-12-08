use super::{Slot, UnixSeconds};
use serde::{Deserialize, Deserializer, Serializer};

pub(super) mod slot {
    use super::*;

    pub(in super::super) fn serialize<S: Serializer>(
        slot: &Slot,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(slot.to_u64())
    }

    pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Slot, D::Error> {
        u64::deserialize(deserializer).map(Slot::new)
    }
}

pub(super) mod unix_seconds {
    use super::*;

    pub(in super::super) fn serialize<S: Serializer>(
        timestamp: &UnixSeconds,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(timestamp.to_i64())
    }

    pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<UnixSeconds, D::Error> {
        i64::deserialize(deserializer).map(UnixSeconds::new)
    }
}
