#![allow(dead_code)]
use crate::{
    cache::StateEntryChange,
    error::StateManagerError,
    merkle_interface::manager::{DBWriteSetWithRoot, MerkleManager},
};
use fr_common::{MerkleRoot, StateKey};
use fr_db::WriteBatch;
use fr_state_merkle_v2::types::{LeafNodeData, StateMerkleError};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

pub(crate) enum MerkleCommand {
    /// Get the current Merkle root from the `MerkleDB`.
    GetMerkleRoot { resp: oneshot::Sender<MerkleRoot> },
    /// Retrieves a leaf node data that corresponds to the given state key from the `MerkleDB`, if exists.
    Retrieve {
        state_key: StateKey,
        resp: oneshot::Sender<Result<Option<LeafNodeData>, StateMerkleError>>,
    },
    /// Prepares `DBWriteSetWithRoot` by processing the provided state entry changes.
    PrepareDirtyCacheCommit {
        state_entry_changes: Vec<(StateKey, StateEntryChange)>,
        resp: oneshot::Sender<Result<Option<DBWriteSetWithRoot>, StateMerkleError>>,
    },
    /// Commits the prepared `DBWriteSetWithRoot` into the `MerkleDB`, in one atomic DB write with the writes that `state_commit_write_batch` already holds.
    ApplyDirtyCacheCommit {
        prepared: DBWriteSetWithRoot,
        /// Holds the `StateDB` writes of the same commit, which must reach the DB together with the `MerkleDB` writes.
        state_commit_write_batch: WriteBatch,
        resp: oneshot::Sender<Result<(), StateMerkleError>>,
    },
}

/// Capacity of the command channel of the Merkle actor.
const MERKLE_COMMAND_CHANNEL_SIZE: usize = 10;

/// Exit reason for an actor task that ended without recording one (e.g. its watcher task was dropped at runtime shutdown).
const UNRECORDED_ACTOR_EXIT_REASON: &str = "the actor task ended without a recorded reason";

/// Handle that `StateManager` uses to send requests to the Merkle actor and to await their responses.
#[derive(Clone)]
pub(crate) struct MerkleManagerHandle {
    sender: mpsc::Sender<MerkleCommand>,
    /// Holds the reason the actor task ended (e.g. its panic message) once it panicked or was cancelled, for the errors of the requests that follow.
    actor_exit_reason: watch::Receiver<Option<String>>,
}

impl MerkleManagerHandle {
    /// Spawns the Merkle actor that owns `merkle_manager` and returns the handle that sends it requests.
    pub(crate) fn spawn(merkle_manager: MerkleManager) -> Self {
        let (sender, receiver) = mpsc::channel(MERKLE_COMMAND_CHANNEL_SIZE);
        let actor_task = tokio::spawn(MerkleActor::new(merkle_manager, receiver).run());
        Self::from_actor_task(sender, actor_task)
    }

    /// Returns the handle of an actor that runs as `actor_task` and receives the requests of `sender`.
    ///
    /// Spawns a watcher task that awaits `actor_task`. When the actor panics or is cancelled, the watcher logs it and records the reason for `actor_closed_error`.
    fn from_actor_task(sender: mpsc::Sender<MerkleCommand>, actor_task: JoinHandle<()>) -> Self {
        let (actor_exit_reason_sender, actor_exit_reason) = watch::channel(None);
        tokio::spawn(async move {
            if let Err(join_error) = actor_task.await {
                tracing::error!("Merkle actor stopped, so every later state commit and Merkle read fails: {join_error}");
                actor_exit_reason_sender.send_replace(Some(join_error.to_string()));
            }
        });
        Self {
            sender,
            actor_exit_reason,
        }
    }

    pub(crate) async fn get_merkle_root(&self) -> Result<MerkleRoot, StateManagerError> {
        let (resp, recv) = oneshot::channel();
        self.request(MerkleCommand::GetMerkleRoot { resp }, recv)
            .await
    }

    pub(crate) async fn retrieve_state(
        &self,
        state_key: StateKey,
    ) -> Result<Option<LeafNodeData>, StateManagerError> {
        let (resp, recv) = oneshot::channel();
        Ok(self
            .request(MerkleCommand::Retrieve { state_key, resp }, recv)
            .await??)
    }

    pub(crate) async fn prepare_dirty_cache_commit(
        &self,
        state_entry_changes: Vec<(StateKey, StateEntryChange)>,
    ) -> Result<Option<DBWriteSetWithRoot>, StateManagerError> {
        let (resp, recv) = oneshot::channel();
        let command = MerkleCommand::PrepareDirtyCacheCommit {
            state_entry_changes,
            resp,
        };
        Ok(self.request(command, recv).await??)
    }

    pub(crate) async fn apply_dirty_cache_commit(
        &self,
        prepared: DBWriteSetWithRoot,
        state_commit_write_batch: WriteBatch,
    ) -> Result<(), StateManagerError> {
        let (resp, recv) = oneshot::channel();
        let command = MerkleCommand::ApplyDirtyCacheCommit {
            prepared,
            state_commit_write_batch,
            resp,
        };
        Ok(self.request(command, recv).await??)
    }

    /// Sends `command` to the actor and awaits the response on `response_receiver`, the receiver of the response sender in `command`.
    /// Fails with `MerkleActorClosed` when the actor has stopped.
    async fn request<T>(
        &self,
        command: MerkleCommand,
        response_receiver: oneshot::Receiver<T>,
    ) -> Result<T, StateManagerError> {
        if self.sender.send(command).await.is_err() {
            return Err(self.actor_closed_error().await);
        }
        match response_receiver.await {
            Ok(response) => Ok(response),
            Err(_) => Err(self.actor_closed_error().await),
        }
    }

    /// Returns the `MerkleActorClosed` error with the reason the actor task ended.
    ///
    /// Waits until the watcher records the reason, because a caller can see the closed channel first. A panic drops the response sender of the request in progress while the task unwinds, before the task ends.
    async fn actor_closed_error(&self) -> StateManagerError {
        let mut actor_exit_reason = self.actor_exit_reason.clone();
        let reason = actor_exit_reason
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|recorded_reason| recorded_reason.clone())
            .unwrap_or_else(|| UNRECORDED_ACTOR_EXIT_REASON.to_string());
        StateManagerError::MerkleActorClosed(reason)
    }
}

/// An actor that holds `MerkleManager` and processes `MerkleCommand` requests.
pub(crate) struct MerkleActor {
    manager: MerkleManager,
    receiver: mpsc::Receiver<MerkleCommand>,
}

impl MerkleActor {
    pub(crate) fn new(manager: MerkleManager, receiver: mpsc::Receiver<MerkleCommand>) -> Self {
        Self { manager, receiver }
    }

    /// Serves commands until every `MerkleManagerHandle` is dropped.
    ///
    /// Every command gets a response. A handle that finds a response channel closed waits for the actor task to end.
    pub(crate) async fn run(mut self) {
        while let Some(command) = self.receiver.recv().await {
            match command {
                MerkleCommand::GetMerkleRoot { resp } => {
                    let root = self.manager.merkle_root();
                    let _ = resp.send(root.clone());
                }
                MerkleCommand::Retrieve { state_key, resp } => {
                    let retrieval_result = self.manager.retrieve(&state_key).await;
                    let _ = resp.send(retrieval_result);
                }
                MerkleCommand::PrepareDirtyCacheCommit {
                    state_entry_changes,
                    resp,
                } => {
                    let prepare_result = self
                        .manager
                        .prepare_dirty_cache_commit(&state_entry_changes)
                        .await;
                    let _ = resp.send(prepare_result);
                }
                MerkleCommand::ApplyDirtyCacheCommit {
                    prepared,
                    state_commit_write_batch,
                    resp,
                } => {
                    let apply_result = self
                        .manager
                        .apply_dirty_cache_commit(prepared, state_commit_write_batch)
                        .await;
                    let _ = resp.send(apply_result);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{error::Error, time::Duration};
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_actor_panic_message_reaches_requests() -> Result<(), Box<dyn Error>> {
        const PANIC_MESSAGE: &str = "panic of the Merkle actor stand-in";
        let (sender, mut receiver) = mpsc::channel(MERKLE_COMMAND_CHANNEL_SIZE);
        // Stands in for the actor. It drops the response sender of its first request and yields before it panics, so the caller sees the closed response channel before the task ends, as it can while a panic unwinds.
        let actor_task = tokio::spawn(async move {
            drop(receiver.recv().await);
            tokio::task::yield_now().await;
            panic!("{PANIC_MESSAGE}");
        });
        let merkle_manager_handle = MerkleManagerHandle::from_actor_task(sender, actor_task);

        // The first request finds its response channel closed, and the second one the command channel
        let request_in_progress_result = merkle_manager_handle.get_merkle_root().await;
        let later_request_result = merkle_manager_handle.get_merkle_root().await;

        for request_result in [request_in_progress_result, later_request_result] {
            assert!(
                matches!(
                    &request_result,
                    Err(StateManagerError::MerkleActorClosed(reason)) if reason.contains(PANIC_MESSAGE)
                ),
                "expected MerkleActorClosed with the panic message, got {request_result:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_actor_exit_without_panic_gives_fallback_reason() -> Result<(), Box<dyn Error>> {
        let (sender, mut receiver) = mpsc::channel(MERKLE_COMMAND_CHANNEL_SIZE);
        // Stands in for an actor task that ends without a panic, so the watcher records no reason
        let actor_task = tokio::spawn(async move {
            drop(receiver.recv().await);
        });
        let merkle_manager_handle = MerkleManagerHandle::from_actor_task(sender, actor_task);

        // A wait for a reason that never comes would hang the request
        let request_result = timeout(
            Duration::from_secs(5),
            merkle_manager_handle.get_merkle_root(),
        )
        .await?;

        assert!(
            matches!(
                &request_result,
                Err(StateManagerError::MerkleActorClosed(reason)) if reason == UNRECORDED_ACTOR_EXIT_REASON
            ),
            "expected MerkleActorClosed with the fallback reason, got {request_result:?}"
        );
        Ok(())
    }
}
