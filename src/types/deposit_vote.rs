//! Deposit votes: the V1 credit vote, the V2 vote that also authenticates
//! the original deposit token account, and the positional payload both share
//! on the one opcode.

use core::fmt;

use serde::{Deserialize, Serialize};

use super::{
    bridge_message, Action, BridgeMessageTail, DeploymentId, DepositLocator, MicroUsdc,
    OperatorSignature, RegistryEpoch, TxSignature, BRIDGE_VOTE_KIND_DEPOSIT_CREDIT,
    BRIDGE_VOTE_KIND_DEPOSIT_CREDIT_V2,
};
use crate::bridge::DepositTokenAccount;

/// Evidence carried by a deposit vote beyond its V1 credit identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositVoteEvidence {
    V2 {
        deposit_token_account: DepositTokenAccount,
    },
}

impl DepositVoteEvidence {
    pub fn deposit_token_account(self) -> DepositTokenAccount {
        match self {
            Self::V2 {
                deposit_token_account,
            } => deposit_token_account,
        }
    }
}

// Both types must use the same field order and serializers for the V1 prefix.
macro_rules! deposit_vote_payload {
    ($($(#[$attr:meta])* $field:ident: $ty:ty),+ $(,)?) => {
        /// One registry member's V1 vote to credit one observed Solana deposit.
        #[derive(Clone, Debug, Serialize, Deserialize)]
        pub struct VoteDeposit {
            $($(#[$attr])* pub $field: $ty),+
        }

        /// The positional wire shape shared by both versions of the deposit opcode.
        #[derive(Clone, Serialize, Deserialize)]
        #[serde(rename = "VoteDeposit")]
        pub(crate) struct DepositVotePayload {
            $($(#[$attr])* $field: $ty),+,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            evidence: Option<DepositVoteEvidence>,
        }

        impl From<VoteDepositV2> for DepositVotePayload {
            fn from(VoteDepositV2 { vote, evidence }: VoteDepositV2) -> Self {
                let VoteDeposit { $($field),+ } = vote;
                Self { $($field),+, evidence: Some(evidence) }
            }
        }

        impl DepositVotePayload {
            fn into_vote(self) -> VoteDeposit {
                let Self { $($field),+, evidence: _ } = self;
                VoteDeposit { $($field),+ }
            }
        }
    };
}

deposit_vote_payload! {
    /// The receiving engine account the credit pays.
    #[serde(with = "crate::wire_bytes")]
    owner: [u8; 20],
    /// The observed USDC amount in micro-USDC.
    amount_micro_usdc: MicroUsdc,
    /// The observed Solana transfer signature — half of the deposit dedup
    /// identity. Exactly 64 bytes.
    solana_tx_sig: TxSignature,
    /// Instruction locator, the other half of the dedup identity.
    locator: Option<DepositLocator>,
    /// The bridge deployment, as the registry's; signed, so a vote cannot replay on another deployment.
    deployment_id: DeploymentId,
    /// The envelope's chain id; signed, so a vote cannot replay on another chain.
    #[serde(with = "crate::wire_bytes")]
    chain_id: [u8; 32],
    /// The registry epoch the vote is bound to; must be the current one.
    registry_epoch: RegistryEpoch,
    /// Unix ms the member signed at: no later than the executing block's
    /// time, after the bridge's last unpause, and counted for the vote TTL
    /// from here, so a signature cannot be replayed once it expires or into
    /// a later unpause.
    signed_at_ms: u64,
    /// 64-byte ed25519 signature over [`Self::vote_message`]; any other
    /// length does not decode.
    signature: OperatorSignature,
}

/// A vote that also authenticates the original deposit token account.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "DepositVotePayload", into = "DepositVotePayload")]
pub struct VoteDepositV2 {
    pub vote: VoteDeposit,
    pub evidence: DepositVoteEvidence,
}

/// A deposit vote payload without the evidence V2 requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingDepositVoteEvidence;

impl fmt::Display for MissingDepositVoteEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("missing V2 deposit vote evidence")
    }
}

impl TryFrom<DepositVotePayload> for VoteDepositV2 {
    type Error = MissingDepositVoteEvidence;

    fn try_from(payload: DepositVotePayload) -> Result<Self, Self::Error> {
        let evidence = payload.evidence.ok_or(MissingDepositVoteEvidence)?;
        Ok(Self {
            vote: payload.into_vote(),
            evidence,
        })
    }
}

impl From<DepositVotePayload> for Action {
    fn from(payload: DepositVotePayload) -> Self {
        match payload.evidence {
            Some(evidence) => Self::VoteDepositV2(VoteDepositV2 {
                vote: payload.into_vote(),
                evidence,
            }),
            None => Self::VoteDeposit(payload.into_vote()),
        }
    }
}

impl VoteDeposit {
    /// The canonical bytes every member signs for a V1 vote.
    pub fn vote_message(&self) -> Vec<u8> {
        self.vote_message_with_evidence(None)
    }

    /// The canonical bytes for this vote, binding V2 evidence when present.
    fn vote_message_with_evidence(&self, evidence: Option<DepositVoteEvidence>) -> Vec<u8> {
        let locator_suffix = self.locator.unwrap_or(DepositLocator::LEGACY).id_suffix();
        let amount = self.amount_micro_usdc.to_micro().to_be_bytes();
        let body: [&[u8]; 4] = [
            &self.owner,
            &amount,
            self.solana_tx_sig.as_bytes(),
            &locator_suffix,
        ];
        let tail = BridgeMessageTail {
            deployment_id: &self.deployment_id,
            chain_id: &self.chain_id,
            registry_epoch: self.registry_epoch,
            signed_at_ms: self.signed_at_ms,
        };
        match evidence {
            None => bridge_message(BRIDGE_VOTE_KIND_DEPOSIT_CREDIT, &body, tail),
            Some(DepositVoteEvidence::V2 {
                deposit_token_account,
            }) => {
                let [owner, amount, signature, locator] = body;
                bridge_message(
                    BRIDGE_VOTE_KIND_DEPOSIT_CREDIT_V2,
                    &[
                        owner,
                        amount,
                        signature,
                        locator,
                        deposit_token_account.as_bytes(),
                    ],
                    tail,
                )
            }
        }
    }
}

impl VoteDepositV2 {
    /// The canonical bytes every member signs for a V2 vote.
    pub fn vote_message(&self) -> Vec<u8> {
        self.vote.vote_message_with_evidence(Some(self.evidence))
    }
}
