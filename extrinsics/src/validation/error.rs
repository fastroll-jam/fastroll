use crate::utils::guarantor_rotation::GuarantorAssignmentError;
use fr_block::{header_db::BlockHeaderDBError, types::block::BlockHeaderError};
use fr_codec::JamCodecError;
use fr_common::{CoreIndex, ServiceId, ValidatorIndex};
use fr_crypto::error::CryptoError;
use fr_state::error::StateManagerError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum XtError {
    // Common validation errors
    #[error("Invalid validator index (out of range)")]
    InvalidValidatorIndex,

    // Assurances validation errors
    #[error("The number of assurance entries ({0}) exceeds the allowed validator count ({1})")]
    AssurancesEntryLimitExceeded(usize, usize),
    #[error("Duplicate assurer.")]
    DuplicateAssurer,
    #[error("Assurance entries must be sorted by validator index")]
    AssurancesNotSorted,
    #[error("Invalid parent hash for assurance entry submitted: Extrinsic: {0}, Header: {1}. Assurer: {2}")]
    InvalidAssuranceParentHash(String, String, ValidatorIndex),
    #[error("Invalid assurance signature. Assurer: {0}")]
    InvalidAssuranceSignature(ValidatorIndex),
    #[error("No pending report found for core {0}. Assurer: {1}")]
    NoPendingReportForCore(CoreIndex, ValidatorIndex),

    // Disputes validation errors
    #[error("The number of verdict entries ({0}) exceeds the allowed verdicts ({1})")]
    VerdictsEntryLimitExceeded(usize, usize),
    #[error("The number of culprit entries ({0}) exceeds the allowed culprits ({1})")]
    CulpritsEntryLimitExceeded(usize, usize),
    #[error("The number of fault entries ({0}) exceeds the allowed faults ({1})")]
    FaultsEntryLimitExceeded(usize, usize),
    #[error("Verdict entry already exists in past dispute sets")]
    VerdictAlreadyExists,
    #[error("Verdicts entries must be sorted correctly")]
    VerdictsNotSorted,
    #[error("Judgments must be sorted by validator index")]
    JudgmentsNotSorted,
    #[error("Culprits entries must be sorted correctly")]
    CulpritsNotSorted,
    #[error("Faults entries must be sorted correctly")]
    FaultsNotSorted,
    #[error("Duplicate verdict entry found")]
    DuplicateVerdict,
    #[error("Duplicate judgment entry found")]
    DuplicateJudgment,
    #[error("Duplicate culprit entry found")]
    DuplicateCulprit,
    #[error("Duplicate fault entry found")]
    DuplicateFault,
    #[error("Fault vote does not contradict a good or bad judgment of its report. Validator Ed25519 key: {0}")]
    NotFault(String),
    #[error("Verdicts with all positive votes must have at least one fault for the corresponding work report. Work report hash: {0}")]
    NotEnoughFault(String),
    #[error(
        "Culprit is already in the punish set of the disputes state. Validator Ed25519 key: {0}"
    )]
    CulpritAlreadyReported(String),
    #[error(
        "Fault is already in the punish set of the disputes state. Validator Ed25519 key: {0}"
    )]
    FaultAlreadyReported(String),
    #[error(
        "Culprit guarantor key is not part of the active or past set. Validator Ed25519 key: {0}"
    )]
    InvalidCulpritsGuarantorKey(String),
    #[error("Fault auditor key is not part of the active or past set. Validator Ed25519 key: {0}")]
    InvalidFaultsAuditorKey(String),
    #[error("Epoch index of the verdict is older than the previous epoch. Epoch index: {0}, Current epoch index: {1}")]
    InvalidJudgmentsAge(u32, u32),
    #[error(
        "Report hash of culprit entry is not in the posterior bad set. Validator Ed25519 key: {0}"
    )]
    InvalidCulpritReportHash(String),
    #[error("Positive votes count must be 0, a third of the validator set, or all judgments. Provided: {0}.")]
    InvalidVotesCount(usize),
    #[error("Judgments count of a verdict must be the supermajority of its validator set. Provided: {0}, Expected: {1}")]
    InvalidJudgmentsCount(usize, usize),
    #[error("Invalid signature for judgment. Voter validator index: {0}")]
    InvalidJudgmentSignature(ValidatorIndex),
    #[error("Invalid culprit signature. Validator Ed25519 key: {0}")]
    InvalidCulpritSignature(String),
    #[error("Invalid fault signature. Validator Ed25519 key: {0}")]
    InvalidFaultSignature(String),

    // Guarantees validation errors
    #[error("The number of guarantee entries ({0}) exceeds the allowed core count ({1})")]
    GuaranteesEntryLimitExceeded(usize, usize),
    #[error("Guarantee entries must be sorted by core index")]
    GuaranteesNotSorted,
    #[error("Duplicate core index found in guarantees")]
    DuplicateCoreIndex,
    #[error("Invalid core index (out of range)")]
    InvalidCoreIndex,
    #[error("Core is not active under the posterior validator set size. Core index: {0}")]
    InactiveCoreIndex(CoreIndex),
    #[error("Erasure shards count of the work report must equal the posterior validator set size. Core index: {0}, Erasure shards: {1}")]
    InvalidErasureShards(CoreIndex, u16),
    #[error("Duplicate work package hashes found in guarantees")]
    DuplicateWorkPackageHash,
    #[error("Duplicate guarantor entry found")]
    DuplicateGuarantor,
    #[error("Pending report exists for the core {0}.")]
    PendingReportExists(CoreIndex),
    #[error("Invalid authorizer hash in work report. Core index: {0}")]
    InvalidAuthorizerHash(CoreIndex),
    #[error("Work package hash already exists in block history. Core index: {0}, Work package hash: {1}")]
    WorkPackageAlreadyInHistory(CoreIndex, String),
    #[error("Work package hash already exists in the work reports pipeline: Accumulate history or prerequisite set of accumulate queue and pending reports.. Core index: {0}, Work package hash: {1}")]
    WorkPackageAlreadyInPipeline(CoreIndex, String),
    #[error("Prerequisite work package not found. Core index: {0}, Work package hash: {1}")]
    PrerequisiteNotFound(CoreIndex, String),
    #[error("Work report has too many dependencies (prerequisites and segment-root lookup dictionary items). Core index: {0}")]
    TooManyDependencies(CoreIndex),
    #[error("Invalid code hash in work digest. Core index: {0}, Service Id: {1}, Provided code hash: {2}")]
    InvalidCodeHash(CoreIndex, ServiceId, String),
    #[error("Subject service account of work digest is not found in the global state. Core index: {0}, Service Id: {1}")]
    AccountOfWorkDigestNotFound(CoreIndex, ServiceId),
    #[error("Anchor block not found in recent history. Core index: {0}, Provided block hash: {1}")]
    AnchorBlockNotFound(CoreIndex, String),
    #[error("Invalid anchor block header hash. Coree index: {0}, Anchor block header hash: {1}")]
    InvalidAnchorHeaderHash(CoreIndex, String),
    #[error("Invalid anchor block state root. Core index: {0}, Anchor block header hash: {1}")]
    InvalidAnchorStateRoot(CoreIndex, String),
    #[error("Failed to calculate the MMR root.")]
    MMRCalculationFailed,
    #[error("Invalid anchor block BEEFY MMR root. Core index: {0}, Anchor block header hash: {1}")]
    InvalidAnchorBeefyRoot(CoreIndex, String),
    #[error("Invalid anchor block timeslot. Core index: {0}, Anchor block header hash: {1}")]
    InvalidAnchorTimeslot(CoreIndex, String),
    #[error(
        "Lookup anchor block timed out. Core index: {0}, Lookup anchor block header hash: {1}"
    )]
    LookupAnchorBlockTimeout(CoreIndex, String),
    #[error("Lookup anchor block is not found from the ancestor header set. Core index: {0}, Lookup anchor block header hash: {1}")]
    LookupAnchorBlockNotFoundFromAncestorSet(CoreIndex, String),
    #[error("Invalid lookup anchor block state root. Core index: {0}, Lookup anchor block header hash: {1}")]
    InvalidLookupAnchorStateRoot(CoreIndex, String),
    #[error("Invalid number of guarantors ({0}), must be 2 or 3. Core index: {1}")]
    InvalidGuarantorCount(usize, CoreIndex),
    #[error("Credentials in guarantee must be sorted by the validator index. Core index: {0}")]
    CredentialsNotSorted(CoreIndex),
    #[error("Invalid guarantees signature. Guarantor: {0}")]
    InvalidGuaranteesSignature(ValidatorIndex),
    #[error("Invalid core index for the guarantor. Guarantor: {0}, assigned core: {1}, work report core: {2}")]
    GuarantorNotAssignedForCore(ValidatorIndex, CoreIndex, CoreIndex),
    #[error("Timeslot of the work report is later than the current timeslot")]
    WorkReportTimeslotInFuture,
    #[error("Timeslot of the work report is older than the previous guarantor rotation")]
    WorkReportTimeslotTooOld,
    #[error("Segments root lookup dictionary entry of the work report was not found in the recent history")]
    SegmentsRootLookupEntryNotFound,
    #[error("Segments root lookup dictionary entry of the work report was found in the recent history but has an invalid value")]
    SegmentsRoofLookupEntryInvalidValue,
    #[error("Work report has no work digests")]
    WorkReportWithoutDigests,
    #[error("Work report output size limit exceeded")]
    WorkReportOutputSizeLimitExceeded,
    #[error("Work report's total gas allotted for accumulation exceeds its limit")]
    WorkReportTotalGasTooHigh,
    #[error("Work report's total refine gas used exceeds the work-package limit G_R")]
    WorkReportRefineGasTooHigh,
    #[error("Work report's total imports exceed the work-package limit W_M")]
    WorkReportTooManyImports,
    #[error("Work report's total exports exceed the work-package limit W_X")]
    WorkReportTooManyExports,
    #[error("Work report's segment count is not the total exports of its digests")]
    WorkReportSegmentCountMismatch,
    #[error("Work report's total extrinsics exceed the work-package limit T")]
    WorkReportTooManyExtrinsics,
    #[error("Work report's total input size exceeds the work-package limit W_I")]
    WorkReportInputSizeTooLarge,
    #[error("Work report's bundle length exceeds the work-package bundle limit W_B")]
    WorkReportBundleTooLarge,
    #[error("Work report's authorizer gas used exceeds the work-package limit G_I")]
    WorkReportAuthGasTooHigh,
    #[error("Service account's accumulate gas limit is too low to process work digest")]
    ServiceAccountGasLimitTooLow,
    #[error("Guarantor's Ed25519 public key is in the offenders set. Guarantor: {0}")]
    BannedValidator(ValidatorIndex),

    // Preimages validation errors
    #[error("The number of preimage entries ({0}) exceeds the allowed preimages ({1})")]
    PreimagesEntryLimitExceeded(usize, usize),
    #[error("The total size of preimage data ({0} octets) exceeds the allowed size ({1} octets)")]
    PreimageDataSizeLimitExceeded(usize, usize),
    #[error("Preimage lookups must be sorted by service id and preimage data")]
    PreimageLookupsNotSorted,
    #[error("Duplicate preimage lookup entry found")]
    DuplicatePreimageLookup,
    #[error("Preimage already integrated into the state. Service id: {0}")]
    PreimageAlreadyIntegrated(ServiceId),
    #[error("Preimage is not solicited. Service id: {0}")]
    PreimageNotSolicited(ServiceId),

    // Ticket validation errors
    #[error("The number of ticket entries ({0}) exceeds the allowed tickets ({1})")]
    TicketsEntryLimitExceeded(usize, usize),
    #[error("Duplicate ticket found in accumulator")]
    DuplicateTicket,
    #[error("Tickets Xt includes useless tickets")]
    UselessTickets,
    #[error("Ticket entries must be sorted by proof hash")]
    TicketsNotSorted,
    #[error("Invalid VRF proof for ticket entry. Proof: {0}")]
    InvalidTicketProof(String),
    #[error("Invalid ticket attempt number ({0}), must be 0 or 1")]
    InvalidTicketAttemptNumber(u8),
    #[error("Ticket submission period has ended. Current slot phase: {0}")]
    TicketSubmissionClosed(u32),

    // External errors
    #[error("StateManagerError: {0}")]
    StateManagerError(#[from] StateManagerError),
    #[error("BlockHeaderDBError: {0}")]
    BlockHeaderDBError(#[from] BlockHeaderDBError),
    #[error("BlockHeaderError: {0}")]
    BlockHeaderError(#[from] BlockHeaderError),
    #[error("JamCodecError: {0}")]
    JamCodecError(#[from] JamCodecError),
    #[error("CryptoError: {0}")]
    CryptoError(#[from] CryptoError),
    #[error("GuarantorAssignmentError: {0}")]
    GuarantorAssignmentError(#[from] GuarantorAssignmentError),
}
