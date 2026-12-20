use crate::{
    impl_simple_state_component,
    state_utils::{SimpleStateComponent, StateComponent, StateEntryType, StateKeyConstant},
};
use fr_codec::{decode_dictionary, prelude::*};
use fr_common::{ServiceId, UnsignedGas, CORE_COUNT};
use fr_limited_vec::FixedVec;
use std::{
    collections::BTreeMap,
    fmt::{Display, Formatter},
};

pub type AssignServices = FixedVec<ServiceId, CORE_COUNT>;
pub type AlwaysAccumulateServices = BTreeMap<ServiceId, UnsignedGas>;

/// Identifier of services that are allowed to conduct privileged state transitions,
/// along with metadata of the always-accumulate services.
///
/// Represents `χ` of the GP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivilegedServices {
    /// `M`: A privileged service that can alter privileged services state.
    pub manager_service: ServiceId,
    /// `A`: Privileged services that can alter the auth queue, one for each core.
    pub assign_services: AssignServices,
    /// `V`: A privileged service that can alter the staging validator set (`ι`).
    pub designate_service: ServiceId,
    /// `R`: A privileged service that can create new services with small IDs in the protected range.
    pub registrar_service: ServiceId,
    /// `Z`: A mapping of always-accumulate services and their basic gas usages.
    pub always_accumulate_services: AlwaysAccumulateServices,
}
impl_simple_state_component!(PrivilegedServices, PrivilegedServices);

impl Display for PrivilegedServices {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        writeln!(f, "PrivilegedService {{")?;
        writeln!(f, "  manager: {}", self.manager_service)?;
        writeln!(f, "  assign: [")?;
        for s in self.assign_services.iter() {
            writeln!(f, "    {s},")?;
        }
        writeln!(f, "  ]")?;
        writeln!(f, "  designate: {}", self.designate_service)?;
        writeln!(f, "  registrar: {}", self.registrar_service)?;
        writeln!(f, "  always_accumulate: [")?;
        for (s, g) in self.always_accumulate_services.iter() {
            writeln!(f, "    (service={s}, gas={g}),")?;
        }
        writeln!(f, "  ]")?;
        write!(f, "}}")
    }
}

impl JamEncode for PrivilegedServices {
    fn size_hint(&self) -> usize {
        4 + 4 * CORE_COUNT
            + 4
            + 4
            + self.always_accumulate_services.len().size_hint()
            + 12 * self.always_accumulate_services.len()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.manager_service.encode_to_fixed(dest, 4)?;
        for assign_service in &self.assign_services {
            assign_service.encode_to_fixed(dest, 4)?;
        }
        self.designate_service.encode_to_fixed(dest, 4)?;
        self.registrar_service.encode_to_fixed(dest, 4)?;
        self.always_accumulate_services.len().encode_to(dest)?;
        for (service_id, gas_limit) in &self.always_accumulate_services {
            service_id.encode_to_fixed(dest, 4)?;
            gas_limit.encode_to_fixed(dest, 8)?;
        }
        Ok(())
    }
}

impl JamDecode for PrivilegedServices {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        let manager_service = ServiceId::decode_fixed(input, 4)?;
        let mut assign_services_vec = Vec::with_capacity(CORE_COUNT);
        for _ in 0..CORE_COUNT {
            let assign_service = ServiceId::decode_fixed(input, 4)?;
            assign_services_vec.push(assign_service);
        }
        let assign_services = AssignServices::try_from(assign_services_vec).map_err(|_| {
            JamCodecError::InvalidSize(
                "assign_services_vec should have length of CORE_COUNT".to_string(),
            )
        })?;
        let designate_service = ServiceId::decode_fixed(input, 4)?;
        let registrar_service = ServiceId::decode_fixed(input, 4)?;
        let always_accumulate_services = decode_dictionary(input, |input| {
            Ok((
                ServiceId::decode_fixed(input, 4)?,
                UnsignedGas::decode_fixed(input, 8)?,
            ))
        })?;

        Ok(Self {
            manager_service,
            assign_services,
            designate_service,
            registrar_service,
            always_accumulate_services,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn test_decode_rejects_always_accumulate_services_not_ascending() -> Result<(), Box<dyn Error>>
    {
        let privileged_services = PrivilegedServices {
            always_accumulate_services: AlwaysAccumulateServices::from([(1, 100), (2, 100)]),
            ..Default::default()
        };
        let encoded = privileged_services.encode()?;
        // The encoding ends with the two always-accumulate entries, each a 4-octet service id and an 8-octet gas
        let entries_start = encoded.len() - 24;

        // Service ids 2 then 1
        let mut swapped_service_ids = encoded.clone();
        swapped_service_ids[entries_start..].rotate_left(12);
        // Service id 1 twice
        let mut repeated_service_id = encoded;
        repeated_service_id.copy_within(entries_start..entries_start + 12, entries_start + 12);

        for unordered_encoding in [swapped_service_ids, repeated_service_id] {
            assert!(matches!(
                PrivilegedServices::decode(&mut unordered_encoding.as_slice()),
                Err(JamCodecError::DictionaryKeysNotAscending { entry_index: 1 })
            ));
        }
        Ok(())
    }
}
