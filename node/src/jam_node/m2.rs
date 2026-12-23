//! Reads the M2 harness node configuration.
use fr_block::types::block::BlockHeader;
use fr_codec::prelude::*;
use fr_common::{
    is_validator_set_size, ticket_entries_per_validator, ByteArray, ByteEncodable, StateKey,
    CORE_COUNT, EPOCH_LENGTH, GUARANTOR_ROTATION_PERIOD, MAX_LOOKUP_ANCHOR_AGE,
    MAX_VALIDATOR_COUNT, PREIMAGE_EXPIRATION_PERIOD, SLOT_DURATION, TICKET_CONTEST_DURATION,
};
use fr_crypto::{
    hash,
    traits::SecretKey,
    types::{BandersnatchSecretKey, Ed25519SecretKey},
    Blake2b256,
};
use fr_network::manager::LocalNodeInfo;
use fr_state::{
    state_utils::{get_simple_state_key, SimpleStateComponent},
    types::{
        privileges::PrivilegedServices, AccumulateHistory, AccumulateQueue, ActiveSet, AuthPool,
        AuthQueue, BlockHistory, DisputesState, EpochEntropy, LastAccumulateOutputs,
        OnChainStatistics, PastSet, PendingReports, SafroleState, StagingSet, Timeslot,
    },
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env,
    error::Error,
    net::{Ipv6Addr, SocketAddrV6},
    path::{Path, PathBuf},
};

/// Validated genesis and local identity for a fresh M2 harness node.
pub struct M2NodeConfig {
    pub(crate) genesis_header: BlockHeader,
    pub(crate) genesis_state: BTreeMap<StateKey, Vec<u8>>,
    pub(crate) node_info: LocalNodeInfo,
    pub(crate) bandersnatch_secret: BandersnatchSecretKey,
    pub(crate) listen_addr: SocketAddrV6,
    pub(crate) db_path: PathBuf,
}

#[derive(Deserialize)]
struct M2Spec {
    #[serde(deserialize_with = "deserialize_unique_map")]
    parameters: BTreeMap<String, u64>,
    genesis_header: String,
    #[serde(deserialize_with = "deserialize_unique_map")]
    genesis_state: BTreeMap<String, String>,
    bootnodes: Vec<String>,
}

impl M2NodeConfig {
    /// Loads the harness environment without exposing its secret values.
    pub fn from_env() -> Result<Self, Box<dyn Error>> {
        let spec = read_env("JAM_M2_SPEC")?;
        let ed25519 = read_seed("JAM_M2_ED25519_SECRET")?;
        let bandersnatch = read_seed("JAM_M2_BANDERSNATCH_SECRET")?;
        let listen_addr = read_env("JAM_M2_LISTEN")?.parse()?;
        let public_addr = parse_public_addr(&read_env("JAM_M2_PUBLIC_ADDR")?)?;
        let data_dir = PathBuf::from(read_env("JAM_M2_DATA_PATH")?);
        Self::load(
            Path::new(&spec),
            ed25519,
            bandersnatch,
            listen_addr,
            public_addr,
            &data_dir,
        )
    }

    /// Validates genesis encoding, compiled chain parameters and local validator identity.
    pub fn load(
        spec_path: &Path,
        ed25519: ByteArray<32>,
        bandersnatch: ByteArray<32>,
        listen_addr: SocketAddrV6,
        public_addr: SocketAddrV6,
        data_dir: &Path,
    ) -> Result<Self, Box<dyn Error>> {
        if data_dir.as_os_str().is_empty() {
            return Err("Missing JAM_M2_DATA_PATH".into());
        }
        let spec: M2Spec = serde_json::from_reader(std::fs::File::open(spec_path)?)?;
        validate_parameters(&spec.parameters)?;
        if !spec.bootnodes.is_empty() {
            return Err(
                "Explicit bootnodes are unsupported; use genesis validator metadata".into(),
            );
        }
        let genesis_header: BlockHeader =
            decode_exact(&Vec::<u8>::from_hex(&spec.genesis_header)?)?;
        let mut genesis_state = BTreeMap::new();
        for (key, value) in spec.genesis_state {
            let key = StateKey::from_slice(&Vec::<u8>::from_hex(&key)?)?;
            if genesis_state
                .insert(key, Vec::<u8>::from_hex(&value)?)
                .is_some()
            {
                return Err("Duplicate genesis state key".into());
            }
        }
        let active_set = validate_state(&genesis_state, &genesis_header)?;
        let ed25519_key = Ed25519SecretKey::from_seed(&ed25519)?.public_key()?;
        let mut matching = active_set.0.iter().filter(|key| key.ed25519 == ed25519_key);
        let validator = matching
            .next()
            .ok_or("Configured Ed25519 key does not identify an active validator")?;
        if matching.next().is_some() || validator.metadata.socket_address()? != public_addr {
            return Err("Invalid local validator identity or public address".into());
        }
        let bandersnatch_secret =
            derive_bandersnatch_secret(&bandersnatch, &validator.bandersnatch)?;
        if active_set
            .0
            .iter()
            .filter(|key| key.bandersnatch == validator.bandersnatch)
            .count()
            != 1
        {
            return Err("Duplicate local Bandersnatch key in active validator set".into());
        }
        Ok(Self {
            genesis_header,
            genesis_state,
            node_info: LocalNodeInfo::new(public_addr, validator.clone()),
            bandersnatch_secret,
            listen_addr,
            db_path: data_dir.join("rocksdb"),
        })
    }
}

// The M2 runner exports its validator master seed as `JAM_M2_BANDERSNATCH_SECRET`.
// Also accept a direct Bandersnatch seed, when it derives precisely the configured validator key.
fn derive_bandersnatch_secret(
    seed: &[u8; 32],
    expected: &fr_crypto::types::BandersnatchPubKey,
) -> Result<BandersnatchSecretKey, Box<dyn Error>> {
    let direct = BandersnatchSecretKey::from_seed(seed)?;
    if direct.public_key()? == *expected {
        return Ok(direct);
    }
    // jam-std-common `SecretKeyset::from_seed` separates the signing keys with distinct domains.
    let derived_seed =
        hash::<Blake2b256>(&[b"jam_val_key_bandersnatch".as_slice(), seed].concat())?;
    let derived = BandersnatchSecretKey::from_seed(&derived_seed)?;
    if derived.public_key()? != *expected {
        return Err("Configured Bandersnatch seed does not match active validator".into());
    }
    Ok(derived)
}

fn deserialize_unique_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct UniqueMap<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<String, V>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a map with unique keys")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut access: M,
        ) -> Result<Self::Value, M::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry()? {
                if map.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("Duplicate M2 spec key"));
                }
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

fn read_env(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("Missing or invalid {name}").into())
}

fn read_seed(name: &str) -> Result<ByteArray<32>, Box<dyn Error>> {
    let seed = read_env(name)?;
    let bytes = Vec::<u8>::from_hex(&seed).map_err(|_| format!("Invalid {name}"))?;
    ByteArray::from_slice(&bytes).map_err(|_| format!("Invalid length of {name}").into())
}

fn parse_public_addr(value: &str) -> Result<SocketAddrV6, Box<dyn Error>> {
    if let Ok(addr) = value.parse() {
        return Ok(addr);
    }
    let (ip, port) = value.rsplit_once(':').ok_or("Invalid JAM_M2_PUBLIC_ADDR")?;
    Ok(SocketAddrV6::new(
        ip.parse::<Ipv6Addr>()?,
        port.parse()?,
        0,
        0,
    ))
}

fn validate_parameters(parameters: &BTreeMap<String, u64>) -> Result<(), Box<dyn Error>> {
    for (name, expected) in [
        ("validators", MAX_VALIDATOR_COUNT as u64),
        ("cores", CORE_COUNT as u64),
        ("epoch_length", EPOCH_LENGTH as u64),
        ("ticket_submission_end", TICKET_CONTEST_DURATION as u64),
        (
            "tickets_per_validator",
            ticket_entries_per_validator(MAX_VALIDATOR_COUNT) as u64,
        ),
        ("rotation_period", GUARANTOR_ROTATION_PERIOD as u64),
        ("max_lookup_anchor_age", MAX_LOOKUP_ANCHOR_AGE as u64),
        ("min_turnaround_period", PREIMAGE_EXPIRATION_PERIOD as u64),
        ("slot_period_sec", SLOT_DURATION),
    ] {
        if parameters.get(name) != Some(&expected) {
            return Err(format!("M2 parameter {name} must be {expected} for this build").into());
        }
    }
    Ok(())
}

fn decode_exact<T: JamDecode + JamEncode>(bytes: &[u8]) -> Result<T, Box<dyn Error>> {
    let mut input = bytes;
    let value = T::decode(&mut input)?;
    if !input.is_empty() || value.encode()? != bytes {
        return Err("Invalid or noncanonical genesis encoding".into());
    }
    Ok(value)
}

fn decode_state<T: SimpleStateComponent>(
    state: &BTreeMap<StateKey, Vec<u8>>,
) -> Result<T, Box<dyn Error>> {
    let key = get_simple_state_key(T::STATE_KEY_CONSTANT);
    let bytes = state
        .get(&key)
        .ok_or_else(|| format!("Missing genesis state key {key}"))?;
    decode_exact(bytes).map_err(|error| format!("Invalid genesis state key {key}: {error}").into())
}

fn validate_state(
    state: &BTreeMap<StateKey, Vec<u8>>,
    header: &BlockHeader,
) -> Result<ActiveSet, Box<dyn Error>> {
    let active = decode_state::<ActiveSet>(state)?;
    let staging = decode_state::<StagingSet>(state)?;
    let past = decode_state::<PastSet>(state)?;
    let safrole = decode_state::<SafroleState>(state)?;
    if active.0.len() != MAX_VALIDATOR_COUNT
        || !is_validator_set_size(staging.0.len())
        || !is_validator_set_size(past.0.len())
        || !is_validator_set_size(safrole.pending_set.len())
    {
        return Err("Invalid genesis validator set sizes".into());
    }
    let timeslot = decode_state::<Timeslot>(state)?;
    let history = decode_state::<BlockHistory>(state)?;
    let hash = header.hash()?;
    if timeslot.slot() != header.timeslot_index()
        || !history
            .get_latest_history()
            .is_some_and(|entry| entry.header_hash == hash && entry.timeslot == timeslot.slot())
    {
        return Err("Genesis timeslot or history does not match header".into());
    }
    decode_state::<AuthPool>(state)?;
    decode_state::<AuthQueue>(state)?;
    decode_state::<DisputesState>(state)?;
    decode_state::<EpochEntropy>(state)?;
    decode_state::<PendingReports>(state)?;
    decode_state::<PrivilegedServices>(state)?;
    decode_state::<OnChainStatistics>(state)?;
    decode_state::<AccumulateQueue>(state)?;
    decode_state::<AccumulateHistory>(state)?;
    decode_state::<LastAccumulateOutputs>(state)?;
    Ok(active)
}

#[cfg(all(test, feature = "tiny"))]
mod tests {
    use super::*;
    use crate::{
        genesis::{genesis_simple_state, load_genesis_block},
        jam_node::init::init_m2_node,
    };
    use fr_state::{
        state_utils::get_account_metadata_state_key,
        types::{generate_fallback_keys, AccountMetadata, BlockHistoryEntry, SlotSealers},
    };
    use serde_json::{json, Value};
    use std::net::UdpSocket;
    use tempfile::tempdir;

    fn insert_state<T: SimpleStateComponent>(
        state: &mut BTreeMap<StateKey, Vec<u8>>,
        value: T,
    ) -> Result<(), Box<dyn Error>> {
        state.insert(get_simple_state_key(T::STATE_KEY_CONSTANT), value.encode()?);
        Ok(())
    }

    const LOCAL_INDEX: usize = 3;
    const ED25519_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    // RFC 8032, section 7.1, TEST 1.
    const ED25519_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    struct Fixture {
        spec: Value,
        state: BTreeMap<StateKey, Vec<u8>>,
        header: BlockHeader,
        public_addr: SocketAddrV6,
    }

    fn fixture() -> Result<Fixture, Box<dyn Error>> {
        let mut header = load_genesis_block().header;
        header.set_timeslot(12);
        let mut ss = genesis_simple_state();
        let public_addr = ss.active_set.0[LOCAL_INDEX].metadata.socket_address()?;
        ss.active_set.0[LOCAL_INDEX].ed25519 =
            fr_crypto::types::Ed25519PubKey::from_hex(ED25519_PUBLIC)?;
        ss.active_set.0[LOCAL_INDEX].bandersnatch =
            BandersnatchSecretKey::from_seed(&[42; 32])?.public_key()?;
        if let Some(marker) = &mut header.data.epoch_marker {
            marker.validators[LOCAL_INDEX].ed25519 = ss.active_set.0[LOCAL_INDEX].ed25519.clone();
            marker.validators[LOCAL_INDEX].bandersnatch =
                ss.active_set.0[LOCAL_INDEX].bandersnatch.clone();
        }
        ss.staging_set.0 = ss.active_set.0.clone();
        ss.past_set.0 = ss.active_set.0.clone();
        ss.safrole.pending_set = ss.active_set.0.clone();
        ss.safrole.slot_sealers = SlotSealers::BandersnatchPubKeys(generate_fallback_keys(
            &ss.active_set.0,
            &Default::default(),
        )?);
        ss.timeslot = Timeslot(12);
        ss.block_history.append(BlockHistoryEntry {
            header_hash: header.hash()?,
            timeslot: 12,
            ..Default::default()
        });
        let mut state = BTreeMap::new();
        insert_state(&mut state, ss.auth_pool)?;
        insert_state(&mut state, ss.auth_queue)?;
        insert_state(&mut state, ss.block_history)?;
        insert_state(&mut state, ss.safrole)?;
        insert_state(&mut state, ss.disputes)?;
        insert_state(&mut state, ss.entropy)?;
        insert_state(&mut state, ss.staging_set)?;
        insert_state(&mut state, ss.active_set)?;
        insert_state(&mut state, ss.past_set)?;
        insert_state(&mut state, ss.reports)?;
        insert_state(&mut state, ss.timeslot)?;
        insert_state(&mut state, ss.privileges)?;
        insert_state(&mut state, ss.onchain_statistics)?;
        insert_state(&mut state, ss.accumulate_queue)?;
        insert_state(&mut state, ss.accumulate_history)?;
        insert_state(&mut state, ss.last_accumulate_outputs)?;
        state.insert(
            get_account_metadata_state_key(123)?,
            AccountMetadata::default().encode()?,
        );
        let encoded: BTreeMap<_, _> = state
            .iter()
            .map(|(key, value)| {
                (
                    format!("0x{}", key.to_hex()),
                    format!("0x{}", value.to_hex()),
                )
            })
            .collect();
        let spec = json!({
            "id": "node-initialization-test",
            "parameters": {"validators":6,"cores":2,"epoch_length":12,"ticket_submission_end":10,"tickets_per_validator":4,"rotation_period":4,"max_lookup_anchor_age":24,"min_turnaround_period":32,"slot_period_sec":6},
            "genesis_header": format!("0x{}", header.encode()?.to_hex()),
            "genesis_state": encoded,
            "bootnodes": []
        });
        Ok(Fixture {
            spec,
            state,
            header,
            public_addr,
        })
    }

    // Computes the GP trie recursively from sorted entries, independently of the state manager's incremental writes.
    fn expected_root(entries: &[(&StateKey, &Vec<u8>)], depth: usize) -> fr_common::StateRoot {
        if entries.is_empty() {
            return Default::default();
        }
        let mut node = [0u8; 64];
        if let [(key, value)] = entries {
            node[1..32].copy_from_slice(key.as_slice());
            if value.len() <= 32 {
                node[0] = 0x80 | value.len() as u8;
                node[32..32 + value.len()].copy_from_slice(value);
            } else {
                node[0] = 0xc0;
                node[32..].copy_from_slice(hash::<Blake2b256>(value).unwrap().as_slice());
            }
        } else {
            let split = entries.partition_point(|(key, _)| {
                key.as_slice()[depth / 8] & (1 << (7 - depth % 8)) == 0
            });
            node[..32].copy_from_slice(expected_root(&entries[..split], depth + 1).as_slice());
            node[0] &= 0x7f;
            node[32..].copy_from_slice(expected_root(&entries[split..], depth + 1).as_slice());
        }
        hash::<Blake2b256>(&node).unwrap()
    }

    #[tokio::test]
    async fn test_m2_initializes_supplied_genesis_and_identity() -> Result<(), Box<dyn Error>> {
        let Fixture {
            spec,
            state,
            header,
            public_addr,
        } = fixture()?;
        let temp = tempdir()?;
        let spec_path = temp.path().join("spec-m2.json");
        std::fs::write(&spec_path, spec.to_string())?;
        let listen_addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        let config = M2NodeConfig::load(
            &spec_path,
            ByteArray::from_hex(ED25519_SEED)?,
            ByteArray([42; 32]),
            listen_addr,
            public_addr,
            temp.path(),
        )?;
        let node = init_m2_node(config).await?;
        assert_eq!(node.curr_epoch_validator_index, Some(LOCAL_INDEX as u16));
        assert_eq!(node.local_node_info().socket_addr, public_addr);
        assert_eq!(
            node.bandersnatch_secret().public_key()?,
            node.local_node_info().validator_key.bandersnatch
        );
        assert_ne!(node.network_manager().endpoint.local_addr()?.port(), 0);
        let active = decode_state::<ActiveSet>(&state)?;
        let network = node.network_manager();
        let peers = &network.all_validator_peers.0;
        assert_eq!(peers.len(), MAX_VALIDATOR_COUNT - 1);
        for (index, validator) in active.iter().enumerate() {
            let addr = validator.metadata.socket_address()?;
            assert_eq!(peers.contains_key(&addr), index != LOCAL_INDEX);
        }
        let storage = node.storage();
        assert_eq!(
            storage.header_db().get_best_header().hash()?,
            header.hash()?
        );
        let expected = expected_root(&state.iter().collect::<Vec<_>>(), 0);
        assert_eq!(storage.state_manager().merkle_root().await?, expected);
        assert_eq!(
            storage
                .post_state_root_db()
                .get_post_state_root(&header.hash()?)
                .await?,
            Some(expected)
        );
        for (key, value) in state {
            assert_eq!(
                storage
                    .state_manager()
                    .get_raw_state_entry_from_db(&key)
                    .await?,
                Some(value)
            );
        }
        let config = M2NodeConfig::load(
            &spec_path,
            ByteArray::from_hex(ED25519_SEED)?,
            ByteArray([42; 32]),
            listen_addr,
            public_addr,
            temp.path(),
        )?;
        assert!(init_m2_node(config).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn test_m2_rejects_invalid_config_before_writing_database() -> Result<(), Box<dyn Error>>
    {
        let Fixture {
            mut spec,
            public_addr,
            ..
        } = fixture()?;
        let temp = tempdir()?;
        let spec_path = temp.path().join("spec-m2.json");
        std::fs::write(&spec_path, spec.to_string())?;
        let occupied = UdpSocket::bind("[::1]:0")?;
        let listen_addr = occupied.local_addr()?.to_string().parse()?;
        assert!(M2NodeConfig::load(
            &spec_path,
            ByteArray::from_hex(ED25519_SEED)?,
            ByteArray([43; 32]),
            listen_addr,
            public_addr,
            temp.path()
        )
        .is_err());
        let config = M2NodeConfig::load(
            &spec_path,
            ByteArray::from_hex(ED25519_SEED)?,
            ByteArray([42; 32]),
            listen_addr,
            public_addr,
            temp.path(),
        )?;
        assert!(init_m2_node(config).await.is_err());
        spec["parameters"]["epoch_length"] = json!(13);
        std::fs::write(&spec_path, spec.to_string())?;
        assert!(M2NodeConfig::load(
            &spec_path,
            ByteArray::from_hex(ED25519_SEED)?,
            ByteArray([42; 32]),
            listen_addr,
            public_addr,
            temp.path()
        )
        .is_err());
        assert!(!temp.path().join("rocksdb").exists());
        Ok(())
    }

    #[test]
    fn test_m2_rejects_ambiguous_or_malformed_spec() -> Result<(), Box<dyn Error>> {
        let Fixture {
            mut spec,
            state,
            public_addr,
            ..
        } = fixture()?;
        let temp = tempdir()?;
        let spec_path = temp.path().join("spec-m2.json");
        let listen_addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        let load = |spec: &Value| -> Result<M2NodeConfig, Box<dyn Error>> {
            std::fs::write(&spec_path, spec.to_string())?;
            M2NodeConfig::load(
                &spec_path,
                ByteArray::from_hex(ED25519_SEED)?,
                ByteArray([42; 32]),
                listen_addr,
                public_addr,
                temp.path(),
            )
        };
        let mut active = decode_state::<ActiveSet>(&state)?;
        active.0[LOCAL_INDEX + 1].bandersnatch = active.0[LOCAL_INDEX].bandersnatch.clone();
        let active_key = get_simple_state_key(ActiveSet::STATE_KEY_CONSTANT).to_string();
        let original = spec["genesis_state"][&active_key].clone();
        spec["genesis_state"][&active_key] = json!(format!("0x{}", active.encode()?.to_hex()));
        assert!(load(&spec).is_err());
        spec["genesis_state"][&active_key] = original;
        let mut trailing_header = spec.clone();
        trailing_header["genesis_header"] =
            json!(format!("{}00", spec["genesis_header"].as_str().unwrap()));
        assert!(load(&trailing_header).is_err());
        assert!(load(&spec).is_ok());
        let duplicate = spec.to_string().replace(
            "\"genesis_state\":{",
            "\"genesis_state\":{\"duplicate\":\"00\",\"duplicate\":\"00\",",
        );
        assert!(serde_json::from_str::<M2Spec>(&duplicate).is_err());
        assert!(!temp.path().join("rocksdb").exists());
        Ok(())
    }

    #[test]
    fn test_m2_harness_master_seed_derives_validator_key() -> Result<(), Box<dyn Error>> {
        // jam-m2-conformance `keygen::generate`, validator #5 from the runner's actual chain spec.
        let seed = ByteArray::from_hex(
            "0500000005000000050000000500000005000000050000000500000005000000",
        )?;
        let expected = fr_crypto::types::BandersnatchPubKey::from_hex(
            "7ef0acbb01d1ad5da7a1b576aef6ea9a91b979612ff339970c69fe0004d68e05",
        )?;
        let key = derive_bandersnatch_secret(&seed, &expected)?;
        assert_eq!(key.public_key()?, expected);
        Ok(())
    }

    #[test]
    fn test_m2_unbracketed_public_address() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            parse_public_addr("::ffff:127.0.0.1:40005")?,
            "[::ffff:127.0.0.1]:40005".parse()?
        );
        Ok(())
    }
}
