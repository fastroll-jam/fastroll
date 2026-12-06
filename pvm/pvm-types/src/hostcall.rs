use crate::common::RegValue;

#[repr(u8)]
#[derive(Clone, Debug, PartialEq)]
#[allow(non_camel_case_types)]
pub enum HostCallType {
    // General Functions
    GAS = 0,
    GROW_HEAP = 1,
    FETCH = 2,
    LOOKUP = 3,
    READ = 4,
    WRITE = 5,
    INFO = 6,
    // Refine Functions
    HISTORICAL_LOOKUP = 7,
    EXPORT = 8,
    COMPILE = 9,
    MACHINE = 10,
    PEEK = 11,
    POKE = 12,
    PAGES = 13,
    INVOKE = 14,
    EXPUNGE = 15,
    // Accumulate Functions
    BLESS = 16,
    ASSIGN = 17,
    DESIGNATE = 18,
    CHECKPOINT = 19,
    NEW = 20,
    UPGRADE = 21,
    TRANSFER = 22,
    EJECT = 23,
    QUERY = 24,
    SOLICIT = 25,
    FORGET = 26,
    YIELD = 27,
    PROVIDE = 28,
    SUPERVISOR = 29,
    // Debugging (JIP-1)
    LOG = 100,
    // Reserved for invalid host call type
    INVALID = u8::MAX,
}

impl From<RegValue> for HostCallType {
    /// Maps a host-call id `h`, the full immediate of `ecalli`, to its host call.
    /// An id that names no host call maps to `INVALID`.
    fn from(id: RegValue) -> Self {
        match id {
            0 => HostCallType::GAS,
            1 => HostCallType::GROW_HEAP,
            2 => HostCallType::FETCH,
            3 => HostCallType::LOOKUP,
            4 => HostCallType::READ,
            5 => HostCallType::WRITE,
            6 => HostCallType::INFO,
            7 => HostCallType::HISTORICAL_LOOKUP,
            8 => HostCallType::EXPORT,
            9 => HostCallType::COMPILE,
            10 => HostCallType::MACHINE,
            11 => HostCallType::PEEK,
            12 => HostCallType::POKE,
            13 => HostCallType::PAGES,
            14 => HostCallType::INVOKE,
            15 => HostCallType::EXPUNGE,
            16 => HostCallType::BLESS,
            17 => HostCallType::ASSIGN,
            18 => HostCallType::DESIGNATE,
            19 => HostCallType::CHECKPOINT,
            20 => HostCallType::NEW,
            21 => HostCallType::UPGRADE,
            22 => HostCallType::TRANSFER,
            23 => HostCallType::EJECT,
            24 => HostCallType::QUERY,
            25 => HostCallType::SOLICIT,
            26 => HostCallType::FORGET,
            27 => HostCallType::YIELD,
            28 => HostCallType::PROVIDE,
            29 => HostCallType::SUPERVISOR,
            100 => HostCallType::LOG,
            _ => HostCallType::INVALID,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HostCallType::*, *};
    use std::error::Error;

    #[test]
    fn test_host_call_type_from_id() -> Result<(), Box<dyn Error>> {
        let host_call_types_by_id = [
            GAS,
            GROW_HEAP,
            FETCH,
            LOOKUP,
            READ,
            WRITE,
            INFO,
            HISTORICAL_LOOKUP,
            EXPORT,
            COMPILE,
            MACHINE,
            PEEK,
            POKE,
            PAGES,
            INVOKE,
            EXPUNGE,
            BLESS,
            ASSIGN,
            DESIGNATE,
            CHECKPOINT,
            NEW,
            UPGRADE,
            TRANSFER,
            EJECT,
            QUERY,
            SOLICIT,
            FORGET,
            YIELD,
            PROVIDE,
            SUPERVISOR,
        ];
        for (id, host_call_type) in host_call_types_by_id.into_iter().enumerate() {
            assert_eq!(HostCallType::from(id as RegValue), host_call_type, "{id}");
        }
        Ok(())
    }
}
