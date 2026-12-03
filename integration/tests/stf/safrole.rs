//! Safrole state transition integration tests
use async_trait::async_trait;
use fr_asn_types::{common::*, safrole::*};
use fr_block::{
    header_db::BlockHeaderDB,
    types::{
        block::BlockHeader,
        extrinsics::tickets::{TicketsXt, TicketsXtEntry},
    },
};
use fr_common::EntropyHash;
use fr_crypto::types::ValidatorKey;
use fr_state::{
    cache::StateMut,
    error::StateManagerError,
    manager::StateManager,
    types::{
        ActiveSet, DisputesState, EpochEntropy, PastSet, SafroleHeaderMarkers, SafroleState,
        StagingSet, Timeslot,
    },
};
use fr_test_utils::{
    err_map::safrole::map_error_to_custom_code,
    generate_typed_tests,
    stf_harness::{run_loaded_test_case, run_test_case, StateTransitionTest},
};
use fr_transition::{
    error::TransitionError,
    state::{
        entropy::{transition_epoch_entropy_on_epoch_change, transition_epoch_entropy_per_block},
        safrole::{mark_safrole_header_markers, transition_safrole},
        timeslot::transition_timeslot,
        validators::{transition_active_set, transition_past_set},
    },
};
use std::{error::Error, path::Path, sync::Arc};

struct SafroleTest;

#[async_trait]
impl StateTransitionTest for SafroleTest {
    const PATH_PREFIX: &'static str = "jamtestvectors-polkajam/stf/safrole";

    type Input = Input;
    type JamInput = JamInput;
    type State = State;
    type JamTransitionOutput = ();
    type Output = Output;
    type ErrorCode = SafroleErrorCode;

    async fn load_pre_state(
        test_pre_state: &Self::State,
        state_manager: Arc<StateManager>,
    ) -> Result<(), StateManagerError> {
        // Convert ASN pre-state into FastRoll types.
        let pre_safrole = SafroleState::from(test_pre_state);
        let pre_entropy = EpochEntropy::from(test_pre_state.eta.clone());
        let pre_staging_set = StagingSet(test_pre_state.iota.clone().into());
        let pre_active_set = ActiveSet(test_pre_state.kappa.clone().into());
        let pre_past_set = PastSet(test_pre_state.lambda.clone().into());
        let pre_timeslot = Timeslot::new(test_pre_state.tau);
        let pre_post_offenders = test_pre_state.post_offenders.clone();

        // Load pre-state into the state cache.
        state_manager.add_safrole(pre_safrole).await?;
        state_manager.add_staging_set(pre_staging_set).await?;
        state_manager.add_active_set(pre_active_set).await?;
        state_manager.add_past_set(pre_past_set).await?;
        state_manager.add_epoch_entropy(pre_entropy).await?;
        state_manager.add_timeslot(pre_timeslot).await?;
        state_manager.add_disputes(DisputesState::default()).await?;
        state_manager
            .with_mut_disputes(
                StateMut::Update,
                |disputes| -> Result<(), StateManagerError> {
                    disputes.punish_set = pre_post_offenders;
                    Ok(())
                },
            )
            .await?;

        Ok(())
    }

    fn convert_input_type(test_input: &Self::Input) -> Result<Self::JamInput, TransitionError> {
        // Convert ASN Input into FastRoll types.
        let input_timeslot = Timeslot::new(test_input.slot);
        let input_header_entropy_hash = test_input.entropy.clone();
        let input_ticket_entries: Vec<TicketsXtEntry> = test_input
            .extrinsic
            .clone()
            .into_iter()
            .map(AsnTicketEnvelope::into)
            .collect();

        Ok(JamInput {
            slot: input_timeslot,
            entropy: EntropyHash::from(input_header_entropy_hash),
            extrinsic: TicketsXt {
                items: input_ticket_entries,
            },
        })
    }

    async fn run_state_transition(
        state_manager: Arc<StateManager>,
        _header_db: Arc<BlockHeaderDB>,
        new_header: &mut BlockHeader,
        jam_input: Self::JamInput,
    ) -> Result<Self::JamTransitionOutput, TransitionError> {
        // let (input_timeslot, input_header_entropy_hash, input_extrinsic) = jam_input;

        // Run the chain extension procedure.
        let pre_timeslot = state_manager.get_timeslot().await?;
        transition_timeslot(state_manager.clone(), &jam_input.slot).await?;
        let curr_timeslot = state_manager.get_timeslot().await?;
        let epoch_progressed = pre_timeslot.epoch() < curr_timeslot.epoch();
        transition_epoch_entropy_on_epoch_change(state_manager.clone(), epoch_progressed).await?;
        transition_epoch_entropy_per_block(state_manager.clone(), jam_input.entropy).await?;
        transition_past_set(state_manager.clone(), epoch_progressed).await?;
        transition_active_set(state_manager.clone(), epoch_progressed).await?;
        transition_safrole(
            state_manager.clone(),
            &pre_timeslot,
            &curr_timeslot,
            epoch_progressed,
            &jam_input.extrinsic,
        )
        .await?;

        let markers = mark_safrole_header_markers(state_manager, epoch_progressed).await?;
        if let Some(epoch_marker) = markers.epoch_marker {
            new_header.set_epoch_marker(epoch_marker);
        }
        if let Some(winning_tickets_marker) = markers.winning_tickets_marker {
            new_header.set_winning_tickets_marker(winning_tickets_marker);
        }

        Ok(())
    }

    fn map_error_code(e: TransitionError) -> Self::ErrorCode {
        map_error_to_custom_code(e)
    }

    fn extract_output(
        new_header: &BlockHeader,
        _transition_output: Option<&Self::JamTransitionOutput>,
        error_code: &Option<Self::ErrorCode>,
    ) -> Self::Output {
        if let Some(error_code) = error_code {
            return Output::err(error_code.clone());
        }

        // Convert FastRoll output into ASN Output.
        let curr_header_epoch_marker = new_header.epoch_marker().cloned();
        let curr_header_winning_tickets_marker = new_header.winning_tickets_marker().cloned();

        let output_marks = SafroleHeaderMarkers {
            epoch_marker: curr_header_epoch_marker,
            winning_tickets_marker: curr_header_winning_tickets_marker,
        };

        Output::ok(output_marks.into())
    }

    async fn extract_post_state(
        state_manager: Arc<StateManager>,
        pre_state: &Self::State,
        _test_case_post_state: &Self::State,
        error_code: &Option<Self::ErrorCode>,
    ) -> Result<Self::State, StateManagerError> {
        if error_code.is_some() {
            // Rollback state transition
            return Ok(pre_state.clone());
        }

        // Get the posterior state from the state cache.
        let curr_safrole = state_manager.get_safrole().await?;
        let curr_staging_set = state_manager.get_staging_set().await?;
        let curr_active_set = state_manager.get_active_set().await?;
        let curr_past_set = state_manager.get_past_set().await?;
        let curr_entropy = state_manager.get_epoch_entropy().await?;
        let curr_timeslot = state_manager.get_timeslot().await?;
        let curr_post_offenders = state_manager.get_disputes().await?.punish_set;

        // Convert FastRoll types post-state into ASN post-state
        let (gamma_k, gamma_a, gamma_s, gamma_z) = safrole_state_to_gammas(curr_safrole);

        Ok(State {
            tau: curr_timeslot.slot(),
            eta: curr_entropy.into(),
            lambda: curr_past_set.0.into(),
            kappa: curr_active_set.0.into(),
            gamma_k,
            iota: curr_staging_set.0.into(),
            gamma_a,
            gamma_s,
            gamma_z,
            post_offenders: curr_post_offenders,
        })
    }
}

generate_typed_tests! {
    SafroleTest,

    // Success
    // Progress by one slot.
    // Randomness accumulator is updated.
    enact_epoch_change_with_no_tickets_1: "enact-epoch-change-with-no-tickets-1.json",

    // Fail
    // Progress from slot X to slot X.
    // Timeslot must be strictly monotonic.
    enact_epoch_change_with_no_tickets_2: "enact-epoch-change-with-no-tickets-2.json",

    // Success
    // Progress from a slot at the begin of the epoch to a slot in the epoch's tail.
    // Tickets mark is not generated (no enough tickets).
    enact_epoch_change_with_no_tickets_3: "enact-epoch-change-with-no-tickets-3.json",

    // Success
    // Progress from epoch's tail to next epoch.
    // Authorities and entropies are rotated. Epoch mark is generated.
    enact_epoch_change_with_no_tickets_4: "enact-epoch-change-with-no-tickets-4.json",

    // Success
    // Progress skipping epochs with a full tickets accumulator.
    // Tickets mark is not generated. Accumulated tickets discarded. Fallback method enacted.
    skip_epochs_1: "skip-epochs-1.json",

    // Success
    // Progress to next epoch by skipping epochs tail with a full tickets accumulator.
    // Tickets mark has no chance to be generated. Accumulated tickets discarded. Fallback method enacted.
    skip_epoch_tail_1: "skip-epoch-tail-1.json",

    // Fail
    // Submit an extrinsic with a bad ticket attempt number.
    publish_tickets_no_mark_1: "publish-tickets-no-mark-1.json",

    // Success
    // Submit good tickets extrinsics from some authorities.
    publish_tickets_no_mark_2: "publish-tickets-no-mark-2.json",

    // Fail
    // Submit one ticket already recorded in the state.
    publish_tickets_no_mark_3: "publish-tickets-no-mark-3.json",

    // Fail
    // Submit tickets in bad order.
    publish_tickets_no_mark_4: "publish-tickets-no-mark-4.json",

    // Fail
    // Submit tickets with bad ring proof.
    publish_tickets_no_mark_5: "publish-tickets-no-mark-5.json",

    // Success
    // Submit some tickets.
    publish_tickets_no_mark_6: "publish-tickets-no-mark-6.json",

    // Fail
    // Submit tickets when epoch's lottery is over.
    publish_tickets_no_mark_7: "publish-tickets-no-mark-7.json",

    // Success
    // Progress into epoch tail, closing the epoch's lottery.
    // No enough tickets, thus no tickets mark is generated.
    publish_tickets_no_mark_8: "publish-tickets-no-mark-8.json",

    // Success
    // Progress into next epoch with no enough tickets.
    // Accumulated tickets are discarded. Epoch mark generated. Fallback method enacted.
    publish_tickets_no_mark_9: "publish-tickets-no-mark-9.json",

    // Success
    // Publish some tickets with an almost full tickets accumulator.
    // Tickets accumulator is not full yet. No ticket is dropped from accumulator.
    publish_tickets_with_mark_1: "publish-tickets-with-mark-1.json",

    // Success
    // Publish some tickets filling the accumulator.
    // Two old tickets are removed from the accumulator.
    publish_tickets_with_mark_2: "publish-tickets-with-mark-2.json",

    // Success
    // Publish some tickets with a full accumulator.
    // Some old ticket are removed to make space for new ones.
    publish_tickets_with_mark_3: "publish-tickets-with-mark-3.json",

    // Success
    // With a full accumulator, conclude the lottery.
    // Tickets mark is generated.
    publish_tickets_with_mark_4: "publish-tickets-with-mark-4.json",

    // Success
    // With a published tickets mark, progress into next epoch.
    // Epoch mark is generated. Tickets are enacted.
    publish_tickets_with_mark_5: "publish-tickets-with-mark-5.json",

    // Success
    // On epoch change we recompute the ring commitment.
    // One of the keys to be used is invalidated (zeroed out) because it belongs to the (posterior) offenders list.
    // One of the keys is just invalid (i.e. it can't be decoded into a valid Bandersnatch point).
    // Both the invalid keys are replaced with the padding point during ring commitment computation.
    #[ignore = "Vector follows GP 0.8.0 and nulls the Ed25519 key of an offender with zeros, where the post-0.8.0 GP change #543 uses `0x02` followed by zeros"]
    enact_epoch_change_with_padding_1: "enact-epoch-change-with-padding-1.json",

    // Success
    // On epoch change the designated set is smaller than the active one.
    // Epoch mark carries the smaller set.
    #[cfg(feature = "full")]
    enact_epoch_change_with_set_resize_1: "enact-epoch-change-with-set-resize-1.json",

    // Success
    // Tickets with attempts allowed by the smaller pending set size, beyond the bound of the full size set.
    #[cfg(feature = "full")]
    enact_epoch_change_with_set_resize_2: "enact-epoch-change-with-set-resize-2.json",

    // Fail
    // Ticket with an attempt beyond the bound of the smaller pending set size.
    #[cfg(feature = "full")]
    enact_epoch_change_with_set_resize_3: "enact-epoch-change-with-set-resize-3.json",

    // Success
    // Next epoch change. The smaller set becomes active.
    // Tickets accumulator is not full, so the sealing keys fall back to a selection from the smaller set.
    #[cfg(feature = "full")]
    enact_epoch_change_with_set_resize_4: "enact-epoch-change-with-set-resize-4.json",

    // Success
    // Ticket on epoch change. One of the new keys belongs to the posterior offenders and is zeroed out.
    // `test_tickets_with_new_offender_nulled_to_null_validator_key` runs it with the offender's Ed25519 key patched to `K_0`.
    #[ignore = "Vector follows GP 0.8.0 and nulls the Ed25519 key of an offender with zeros, where the post-0.8.0 GP change #543 uses `0x02` followed by zeros"]
    tickets_with_new_offender_nulled_1: "tickets-with-new-offender-nulled-1.json",

    // Fail
    // Same block. Ticket proof against the prior epoch ring commitment.
    tickets_with_prior_ring_1: "tickets-with-prior-ring-1.json",

    // Fail
    // Ticket with a full accumulator, above all the accumulated ids, so it would be dropped.
    ticket_not_retained_1: "ticket-not-retained-1.json",

    // Success
    // Same ticket. One accumulated id is above the ticket id and is removed to make space for it.
    ticket_retained_1: "ticket-retained-1.json",
}

/// Checks that `Φ(ι)` writes the null key `K_0` for an offender into `γ'_P` and the epoch mark.
/// Runs `tickets-with-new-offender-nulled-1.json` with the offender's Ed25519 key in the expected `γ'_P` and epoch mark patched from zeros to `K_0` (GP #543).
#[tokio::test]
async fn test_tickets_with_new_offender_nulled_to_null_validator_key() -> Result<(), Box<dyn Error>>
{
    let mut test_case =
        SafroleTest::load_test_case(Path::new("tickets-with-new-offender-nulled-1.json"));
    let Output::ok(AsnOutputMarks {
        epoch_mark: Some(expected_epoch_mark),
        ..
    }) = &mut test_case.output
    else {
        return Err("vector should expect an epoch mark".into());
    };

    // 0-based indices of the offenders in `ι`, which `Φ` nulls in `γ'_P`
    let offender_indices: Vec<usize> = test_case
        .pre_state
        .iota
        .0
        .iter()
        .enumerate()
        .filter(|(_, key)| test_case.pre_state.post_offenders.contains(&key.ed25519))
        .map(|(index, _)| index)
        .collect();
    assert!(
        !offender_indices.is_empty(),
        "vector should hold an offender in `ι`"
    );

    for index in offender_indices {
        test_case.post_state.gamma_k.0[index].ed25519 = ValidatorKey::NULL.ed25519;
        expected_epoch_mark.validators[index].ed25519 = ValidatorKey::NULL.ed25519;
    }

    run_loaded_test_case::<SafroleTest>(test_case).await?;
    Ok(())
}
