use crate::common::WorkPackageImportSegments;
use fr_codec::prelude::*;
use fr_common::{
    workloads::{ExtrinsicInfo, WorkExecutionResult, WorkPackage},
    AuthHash, Balance, ByteArray, CoreIndex, Hash32, SegmentRoot, ServiceId, TimeslotIndex,
    UnsignedGas, WorkPackageHash, TRANSFER_MEMO_SIZE,
};
use std::collections::HashMap;

#[derive(Clone, JamEncode)]
pub struct AccumulateOperand {
    /// `p`: Work package hash (`work_package_hash` of `AvailSpecs`)
    pub work_package_hash: WorkPackageHash,
    /// `e`: Work report segment root (`segment_root` of `AvailSpecs`)
    pub segment_root: SegmentRoot,
    /// `a`: Work report authorizer hash (`authorizer_hash` of `WorkReport`)
    pub authorizer_hash: AuthHash,
    /// `y`: Work item payload hash (`payload_hash` of `WorkDigest`)
    pub work_item_payload_hash: Hash32,
    /// `g`: Gas limit for accumulate (`accumulate_gas_limit` of `WorkDigest`)
    pub accumulate_gas_limit: UnsignedGas,
    /// **`l`**: Work item refine result (`refine_result` of `WorkDigest`)
    pub refine_result: WorkExecutionResult,
    /// **`t`**: Authorization trace (`auth_trace` of `WorkReport`)
    pub auth_trace: Vec<u8>,
}

pub type TransferMemo = ByteArray<TRANSFER_MEMO_SIZE>;

#[derive(Clone, Debug, PartialEq)]
pub struct DeferredTransfer {
    /// `s`: Sender service id
    pub from: ServiceId,
    /// `d`: Receiver service id
    pub to: ServiceId,
    /// `u`: Whether the amount credits the supervisor balance of the receiver, instead of its regular balance
    pub credits_supervisor_balance: bool,
    /// `a`: Token transfer amount
    pub amount: Balance,
    /// `m`: A simple memo transferred alongside the balance
    pub memo: TransferMemo,
    /// `g`: Gas limit for the transfer
    pub gas_limit: UnsignedGas,
}

impl JamEncode for DeferredTransfer {
    fn size_hint(&self) -> usize {
        4 + 4 + self.credits_supervisor_balance.size_hint() + 8 + self.memo.size_hint() + 8
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.from.encode_to_fixed(dest, 4)?;
        self.to.encode_to_fixed(dest, 4)?;
        self.credits_supervisor_balance.encode_to(dest)?;
        self.amount.encode_to_fixed(dest, 8)?;
        self.memo.encode_to(dest)?;
        self.gas_limit.encode_to_fixed(dest, 8)?;
        Ok(())
    }
}

/// Accumulation input item, which is either accumulate operand or deferred transfer.
#[derive(Clone)]
pub enum AccumulateInput {
    Operand(AccumulateOperand),
    Transfer(DeferredTransfer),
}

impl JamEncode for AccumulateInput {
    fn size_hint(&self) -> usize {
        let data_size = match self {
            Self::Operand(operand) => operand.size_hint(),
            Self::Transfer(transfer) => transfer.size_hint(),
        };
        1 + data_size
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        match self {
            Self::Operand(operand) => {
                0u8.encode_to(dest)?;
                operand.encode_to(dest)
            }
            Self::Transfer(transfer) => {
                1u8.encode_to(dest)?;
                transfer.encode_to(dest)
            }
        }
    }
}

/// Accumulate input type, which includes a heterogeneous sequence of wrangled work-digests
/// associated with a certain service and deferred transfers targeted to that service.
/// Also, the total deferred transfers amount to each balance of the service is retained for efficiency.
#[derive(Clone, Default)]
pub struct AccumulateInputs {
    inputs: Vec<AccumulateInput>,
    /// Sum of the deferred transfer amounts that credit the regular balance, capped at `2^64-1` since the receiving balance saturates there
    regular_balance_credit: Balance,
    /// Sum of the deferred transfer amounts that credit the supervisor balance, capped at `2^64-1` for the same reason
    supervisor_balance_credit: Balance,
}

impl AccumulateInputs {
    pub fn new(
        deferred_transfers: Vec<DeferredTransfer>,
        operands: Vec<AccumulateOperand>,
    ) -> Self {
        let total_credit = |credits_supervisor_balance: bool| {
            deferred_transfers
                .iter()
                .filter(|transfer| {
                    transfer.credits_supervisor_balance == credits_supervisor_balance
                })
                .fold(0, |sum: Balance, transfer| {
                    sum.saturating_add(transfer.amount)
                })
        };
        Self {
            regular_balance_credit: total_credit(false),
            supervisor_balance_credit: total_credit(true),
            inputs: deferred_transfers
                .into_iter()
                .map(AccumulateInput::Transfer)
                .chain(operands.into_iter().map(AccumulateInput::Operand))
                .collect::<Vec<_>>(),
        }
    }

    pub fn inputs(&self) -> &Vec<AccumulateInput> {
        &self.inputs
    }

    pub fn has_deferred_transfers(&self) -> bool {
        self.inputs
            .iter()
            .any(|input| matches!(input, AccumulateInput::Transfer(_)))
    }

    pub fn regular_balance_credit(&self) -> Balance {
        self.regular_balance_credit
    }

    pub fn supervisor_balance_credit(&self) -> Balance {
        self.supervisor_balance_credit
    }
}

/// Accumulate entry-point function arguments
///
/// Note: The partial state (**`u`**) is implicitly loaded when accessing the global state
/// within host function execution contexts. The timeslot index (`t`) is directly fetched
/// from the state manager.
#[derive(Clone, Default)]
pub struct AccumulateInvokeArgs {
    /// `t`: Current timeslot index.
    pub curr_timeslot_index: TimeslotIndex,
    /// `s`: The id of the service account to run the accumulation process.
    pub accumulate_host: ServiceId,
    /// `g`: The maximum amount of gas allowed for the accumulation process.
    pub gas_limit: UnsignedGas,
    /// **`i`**: Accumulation inputs sequence, comprised of operands or deferred transfers.
    pub inputs: AccumulateInputs,
}

/// Is-authorized entry-point function arguments
#[derive(Clone)]
pub struct IsAuthorizedInvokeArgs {
    /// **`p`**: Work package
    pub package: WorkPackage,
    /// `c`: Core index to process the work package
    pub core_idx: CoreIndex,
}

pub type ExtrinsicDataMap = HashMap<ExtrinsicInfo, Vec<u8>>;

/// Refine entry-point function arguments
#[derive(Clone, Default)]
pub struct RefineInvokeArgs {
    /// `c`: Index of the core which is executing the refinement.
    pub core_idx: CoreIndex,
    /// `i`: Index of the work item to be refined
    pub item_idx: usize,
    /// `p`: Work package that contains the work item to be refined
    pub package: WorkPackage,
    /// **`r`**: Authorization trace blob
    pub auth_trace: Vec<u8>,
    /// **`ī`**: Fixed-length data segments imported from the import DA
    pub import_segments: WorkPackageImportSegments,
    /// `ς`: Initial offset index of the export segments array
    pub export_segments_offset: usize,
    /// A mapping form `ExtrinsicInfo` to its corresponding extrinsic data blob.
    /// This is expected to be known by guarantors.
    pub extrinsic_data_map: ExtrinsicDataMap,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn test_deferred_transfer_accumulate_input_encoding() -> Result<(), Box<dyn Error>> {
        let input = AccumulateInput::Transfer(DeferredTransfer {
            from: 0x02020202,
            to: 0x03030303,
            credits_supervisor_balance: true,
            amount: 0x0404040404040404,
            memo: TransferMemo::new([0x05; TRANSFER_MEMO_SIZE]),
            gas_limit: 0x0606060606060606,
        });

        let encoded = input.encode()?;

        let mut expected = vec![1]; // Discriminator of a deferred transfer
        expected.extend([0x02; 4]);
        expected.extend([0x03; 4]);
        expected.push(1); // `u`
        expected.extend([0x04; 8]);
        expected.extend([0x05; TRANSFER_MEMO_SIZE]);
        expected.extend([0x06; 8]);
        assert_eq!(encoded, expected);
        assert_eq!(input.size_hint(), encoded.len());
        Ok(())
    }

    #[test]
    fn test_balance_credits_saturate_separately() -> Result<(), Box<dyn Error>> {
        let transfer_of = |credits_supervisor_balance, amount| DeferredTransfer {
            from: 1,
            to: 0,
            credits_supervisor_balance,
            amount,
            memo: TransferMemo::default(),
            gas_limit: 0,
        };
        let inputs = AccumulateInputs::new(
            vec![
                transfer_of(false, Balance::MAX - 1),
                transfer_of(true, 7),
                transfer_of(false, 5),
                transfer_of(true, 3),
            ],
            vec![],
        );

        assert_eq!(inputs.regular_balance_credit(), Balance::MAX);
        assert_eq!(inputs.supervisor_balance_credit(), 10);
        Ok(())
    }
}
