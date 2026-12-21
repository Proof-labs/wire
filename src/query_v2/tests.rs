use super::*;
use serde_json::to_value;

#[test]
fn withdrawal_progress_accepts_the_previous_map_without_a_deadline() {
    #[derive(Serialize, Deserialize)]
    struct PreviousProgress {
        withdrawal_id: WithdrawalId,
        owner: Address,
        request_height: crate::query::FinalizedHeight,
        net_amount: MicroUsdc,
        status: WithdrawalStatus,
        milestone: PreviousMilestone,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum PreviousMilestone {
        Unavailable,
        #[serde(other)]
        Unknown,
    }

    let previous = PreviousProgress {
        withdrawal_id: WithdrawalId::new(9_007_199_254_740_993),
        owner: Address([7; 20]),
        request_height: crate::query::FinalizedHeight(42),
        net_amount: MicroUsdc::new(2_000_000),
        status: WithdrawalStatus::Pending,
        milestone: PreviousMilestone::Unavailable,
    };
    let bytes = encode(&previous).expect("the previous progress map encodes");
    let mut view: WithdrawalProgress = decode(&bytes).expect("the previous map still decodes");
    assert_eq!(view.withdrawal_id, previous.withdrawal_id);
    assert_eq!(view.milestone, WithdrawalMilestone::Unavailable);
    assert_eq!(view.request_deadline, None);

    view.milestone = WithdrawalMilestone::AwaitingAdmission;
    view.request_deadline = Some(UnixSeconds::new(1_800_000_000));
    let bytes = encode(&view).expect("the awaiting-admission map encodes");
    let read_by_old_client: PreviousProgress =
        decode(&bytes).expect("the previous reader skips the new milestone and deadline");
    assert_eq!(read_by_old_client.withdrawal_id, previous.withdrawal_id);
    assert_eq!(read_by_old_client.milestone, PreviousMilestone::Unknown);
    assert_eq!(
        to_value(view).expect("view serializes")["milestone"],
        "awaiting_admission"
    );
}

#[test]
fn insurance_fund_views_preserve_exact_amounts_and_unavailable_values() {
    let ledger = InsuranceFundLedger {
        pool_id: crate::types::InsurancePoolId(255),
        owner: Address([7; 20]),
        registered: false,
        stored_ledger: true,
        cash: 5,
        debt: 9,
        net_cash: -4,
    };
    round_trip(&InsuranceFundDirectory {
        finalized_height: 42,
        finalized_time_ms: 1_000,
        funds: vec![ledger.clone()],
    });
    for notional in [
        InsurancePositionNotional::Priced {
            reference_price: u64::MAX,
            notional_micro_usdc: NotionalMicroUsdc(u128::MAX.to_string()),
        },
        InsurancePositionNotional::Unpriced {
            reason: SettlementReferenceUnavailable::Stale,
        },
        InsurancePositionNotional::UnsupportedBinary,
        InsurancePositionNotional::Unpriced {
            reason: SettlementReferenceUnavailable::ThinBook,
        },
    ] {
        round_trip(&InsuranceFundState {
            finalized_height: 42,
            finalized_time_ms: 1_000,
            fund: ledger.clone(),
            positions_complete: true,
            positions: vec![InsuranceFundPosition {
                market: 1,
                side: Side::Sell,
                size: 1,
                sz_decimals: 0,
                notional,
            }],
        });
    }
    let future =
        rmp_serde::to_vec_named(&std::collections::BTreeMap::from([("status", "new_kind")]))
            .expect("future map encodes");
    assert_eq!(
        decode::<InsurancePositionNotional>(&future).expect("future status decodes"),
        InsurancePositionNotional::Unknown
    );
    let future_reason = rmp_serde::to_vec_named(&std::collections::BTreeMap::from([
        ("status", "unpriced"),
        ("reason", "future_reason"),
    ]))
    .expect("future reason encodes");
    assert_eq!(
        decode::<InsurancePositionNotional>(&future_reason).expect("future reason decodes"),
        InsurancePositionNotional::Unpriced {
            reason: SettlementReferenceUnavailable::Unknown,
        }
    );
}

#[test]
fn authorized_agents_maps_round_trip_without_stored_policy_fields() {
    let view = AuthorizedAgents {
        owner: Address([1; 20]),
        finalized_height: 42,
        agents: vec![Address([2; 20])],
        complete: true,
    };
    let bytes = encode(&view).expect("agent view encodes");
    assert_eq!(
        decode::<AuthorizedAgents>(&bytes).expect("agent view decodes"),
        view
    );
    assert!(matches!(bytes.first(), Some(0x80..=0x8f)), "view is a map");
}

#[test]
fn user_market_leverage_is_a_map_of_maps() {
    let view = UserMarketLeverage {
        owner: Address([1; 20]),
        finalized_height: 42,
        markets: vec![MarketLeverage {
            market: 3,
            user_im_bps: 2_000,
            market_im_bps: 1_000,
            effective_im_bps: 2_000,
        }],
    };
    round_trip(&view);
    let bytes = encode(&view).expect("leverage view encodes");
    assert_eq!(bytes.first(), Some(&fixmap(3)), "view is a map");
    let entry = encode(&view.markets[0]).expect("entry encodes");
    assert_eq!(entry.first(), Some(&fixmap(4)), "entry is a map");
}

/// The withdrawal policy view is a map of three keys, and each amount is a
/// bare integer under its key: another repository reads them by name.
#[test]
fn withdrawal_policy_view_is_a_map_of_bare_amounts() {
    #[derive(Deserialize)]
    struct Untyped {
        min_withdrawal_micro_usdc: serde_json::Value,
        fee_micro_usdc: serde_json::Value,
        is_default: serde_json::Value,
    }
    for view in [
        WithdrawalPolicy {
            min_withdrawal_micro_usdc: MicroUsdc::new(1_000_000),
            fee_micro_usdc: MicroUsdc::new(1_000_000),
            is_default: true,
        },
        WithdrawalPolicy {
            min_withdrawal_micro_usdc: MicroUsdc::new(3_000_000),
            fee_micro_usdc: MicroUsdc::new(2_000_000),
            is_default: false,
        },
    ] {
        let bytes = encode(&view).expect("policy view encodes");
        assert_eq!(bytes.first(), Some(&fixmap(3)), "view is a map");
        let untyped: Untyped = decode(&bytes).expect("policy view decodes");
        assert_eq!(
            untyped.min_withdrawal_micro_usdc,
            serde_json::json!(view.min_withdrawal_micro_usdc.to_micro()),
            "the minimum is a bare integer"
        );
        assert_eq!(
            untyped.fee_micro_usdc,
            serde_json::json!(view.fee_micro_usdc.to_micro()),
            "the fee is a bare integer"
        );
        assert_eq!(untyped.is_default, serde_json::json!(view.is_default));
        round_trip(&view);
    }
}

fn round_trip<T>(view: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + core::fmt::Debug,
{
    let bytes = encode(view).expect("view encodes");
    let decoded: T = decode(&bytes).expect("view decodes");
    assert_eq!(&decoded, view);
}

/// A MessagePack map header for `len` entries, derived from the format's fixmap rule.
fn fixmap(len: u8) -> u8 {
    assert!(len < 16, "fixmap holds at most 15 entries");
    0x80 | len
}

fn order() -> Order {
    Order {
        order_id: 7,
        market: 1,
        owner: Address([1; 20]),
        side: Side::Sell,
        price: 66_750_000_000,
        remaining_quantity: 3,
        original_quantity: Some(5),
        filled_quantity: 2,
        client_order_id: None,
        created_ms: Some(1_700_000_000_000),
        post_only: false,
        reduce_only: true,
    }
}

#[test]
fn views_encode_as_maps_keyed_by_field_name() {
    let bytes = encode(&order()).expect("order encodes");
    assert_eq!(
        bytes.first(),
        Some(&fixmap(12)),
        "a view is a map, not an array"
    );
    let needle = b"remaining_quantity";
    assert!(
        bytes.windows(needle.len()).any(|window| window == needle),
        "field names are the keys"
    );
}

#[test]
fn decoder_ignores_a_key_it_does_not_know() {
    #[derive(Serialize)]
    struct NewerOrder {
        #[serde(flatten)]
        order: Order,
        added_later: String,
    }
    let newer = NewerOrder {
        order: order(),
        added_later: "ignored".to_string(),
    };
    let bytes = encode(&newer).expect("newer order encodes");
    let decoded: Order = decode(&bytes).expect("older reader decodes newer bytes");
    assert_eq!(decoded, order());
}

#[test]
fn unknown_enum_values_decode_as_unknown() {
    #[derive(Serialize)]
    struct NewerLimb {
        state: &'static str,
        reason: &'static str,
    }
    #[derive(Deserialize)]
    struct OlderLimb {
        state: TriggerLimbState,
        reason: TriggerOutcomeReason,
    }
    let bytes = encode(&NewerLimb {
        state: "expired",
        reason: "added_later",
    })
    .expect("newer limb encodes");
    let decoded: OlderLimb = decode(&bytes).expect("older reader decodes newer variants");
    assert_eq!(decoded.state, TriggerLimbState::Unknown);
    assert_eq!(decoded.reason, TriggerOutcomeReason::Unknown);
}

#[test]
fn unknown_tagged_variants_decode_as_unknown() {
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum NewerKind {
        Basket { legs: u8 },
    }
    let bytes = encode(&NewerKind::Basket { legs: 3 }).expect("newer kind encodes");
    assert_eq!(
        decode::<MarketKind>(&bytes).expect("older reader decodes"),
        MarketKind::Unknown
    );
}

#[test]
fn unknown_state_tags_decode_as_unknown() {
    #[derive(Serialize)]
    #[serde(tag = "state", rename_all = "snake_case")]
    enum NewerState {
        Vetoed { by: u8 },
    }
    let bytes = encode(&NewerState::Vetoed { by: 1 }).expect("newer state encodes");
    assert_eq!(
        decode::<ProposalStatus>(&bytes).expect("older reader decodes a proposal status"),
        ProposalStatus::Unknown
    );
    assert_eq!(
        decode::<UpgradeStatus>(&bytes).expect("older reader decodes an upgrade status"),
        UpgradeStatus::Unknown
    );
}

#[test]
fn funded_withdrawal_context_requires_the_pause_state() {
    let debit = FundedPendingWithdrawal {
        withdrawal_id: WithdrawalId::new(7),
        owner: Address([1; 20]),
        destination_owner: SolanaAddress([2; 32]),
        amount_micro_usdc: MicroUsdc::new(3),
        fee_micro_usdc: MicroUsdc::new(1),
        debit_height: DebitHeight::new(4).expect("a debit height is not zero"),
        program_id: SolanaAddress([5; 32]),
        deployment_id: DeploymentId::new([6; 32]),
        request_deadline: UnixSeconds::new(8),
    };

    #[derive(Serialize)]
    struct WithoutPauseState {
        debit: FundedPendingWithdrawal,
        authorization_digest: Option<WithdrawalAuthorizationDigest>,
        registry: Option<OperatorRegistry>,
    }
    let bytes = encode(&WithoutPauseState {
        debit,
        authorization_digest: None,
        registry: None,
    })
    .expect("the context without a pause state encodes");
    assert!(
        decode::<FundedWithdrawalContext>(&bytes).is_err(),
        "a context must name its pause state"
    );

    #[derive(Serialize)]
    #[serde(tag = "state", rename_all = "snake_case")]
    enum LaterPauseState {
        Draining { until_ms: u64 },
    }
    #[derive(Serialize)]
    struct LaterContext {
        debit: FundedPendingWithdrawal,
        authorization_digest: Option<WithdrawalAuthorizationDigest>,
        registry: Option<OperatorRegistry>,
        pause_state: LaterPauseState,
    }
    let bytes = encode(&LaterContext {
        debit,
        authorization_digest: None,
        registry: None,
        pause_state: LaterPauseState::Draining { until_ms: 9 },
    })
    .expect("the later context encodes");
    assert_eq!(
        decode::<FundedWithdrawalContext>(&bytes)
            .expect("a later pause state decodes")
            .pause_state,
        BridgePauseState::Unknown
    );
}

fn market() -> Market {
    Market {
        market: 42,
        ticker: Some("BTC-1-CPY".to_string()),
        kind: MarketKind::Conditional {
            event_id: EventId(1),
            branch: Branch::Yes,
        },
        sz_decimals: 5,
        tick_size: Some(10_000),
        lot_size: None,
        im_bps: 3_334,
        mm_bps: 1_667,
        taker_fee_bps: 5,
        maker_fee_bps: 2,
        fee_tiers: vec![FeeTier {
            min_30d_volume_micro_usdc: 0,
            maker_fee_tenth_bps: -5,
            taker_fee_tenth_bps: 40,
        }],
        funding_interval_ms: None,
        max_funding_rate_bps: 0,
        max_position_size: None,
        max_open_interest: Some(1_000),
        default_ttl_ms: Some(60_000),
        mark: None,
        status: MarketStatus::Halted,
        funding_dead_band_bps: None,
        funding_interest_rate: None,
        settings_sequence: MarketSettingsSequence(3),
        impact_notional: Some(1_000_000_000),
    }
}

#[test]
fn market_round_trips() {
    round_trip(&market());
}

#[test]
fn a_market_without_a_settings_sequence_decodes_at_zero() {
    let mut older = serde_json::to_value(market()).expect("the market converts to a map");
    older
        .as_object_mut()
        .expect("a market is a map")
        .remove("settings_sequence")
        .expect("the market carries its settings sequence");
    let bytes = encode(&older).expect("the older market encodes");
    let decoded: Market = decode(&bytes).expect("a market without the key decodes");
    assert_eq!(
        decoded,
        Market {
            settings_sequence: MarketSettingsSequence(0),
            ..market()
        }
    );
}

#[test]
fn a_market_without_impact_notional_decodes_as_none() {
    let mut older = to_value(market()).expect("the market converts to a map");
    older
        .as_object_mut()
        .expect("a market is a map")
        .remove("impact_notional")
        .expect("the market carries its impact notional");
    let bytes = encode(&older).expect("the older market encodes");
    let decoded: Market = decode(&bytes).expect("a market without the key decodes");
    assert_eq!(
        decoded,
        Market {
            impact_notional: None,
            ..market()
        }
    );
}

#[test]
fn event_and_snapshot_round_trip() {
    let event = Event {
        event_id: EventId(3),
        binary_market: 30,
        question: "Will it rain?".to_string(),
        settlement_ms: 10,
        resolution_window_ms: 20,
        status: EventStatus::Resolved,
        outcome: Some(Outcome::No),
        created_ms: 1,
        resolved_ms: Some(11),
        resolution_source: ResolutionSource::MarketOracle {
            market: 1,
            strike_price: 5,
            comparison: PriceComparison::GreaterThan,
        },
        attached_conditionals: vec![AttachedConditional {
            underlying_market: 1,
            yes_market: 31,
            no_market: 32,
        }],
    };
    round_trip(&event);
    round_trip(&MarketsSnapshot {
        chain_id: Hash32([9; 32]),
        height: 100,
        markets: Vec::new(),
        events: vec![event],
        open_interest: vec![MarketOpenInterest {
            market: 1,
            long: 4,
            short: 3,
        }],
    });
}

#[test]
fn trigger_view_round_trips() {
    round_trip(&PositionTriggers {
        owner: Address([2; 20]),
        market: 1,
        position_epoch: PositionEpoch(4),
        position_side: Side::Buy,
        client_group_id: Some(ClientTriggerGroupId(9)),
        stop_loss: Some(TriggerLimbInfo {
            trigger_price: 60_000_000_000,
            max_slippage_bps: TriggerSlippageBps(50),
            client_trigger_id: None,
            state: TriggerLimbState::Partial,
            last_outcome: Some(TriggerOutcome {
                requested_quantity: 10,
                filled_quantity: 4,
                reason: Some(TriggerOutcomeReason::NoEligibleLiquidity),
            }),
        }),
        take_profit: None,
    });
}

/// Bytes from a node that predates `totals_complete` decode as complete: that
/// node refused an account it could not value whole.
#[test]
fn an_account_without_totals_complete_decodes_as_complete() {
    let account = Account {
        balance: 100,
        equity: 90,
        total_mm: 10,
        total_im: 20,
        margin_ratio_bps: Some(9_000),
        binding_scenario: Vec::new(),
        fees_accrued: 0,
        volume_30d_micro_usdc: 0,
        cashout_equity: 90,
        positions: Vec::new(),
        unpriced: Vec::new(),
        totals_complete: true,
        orders: Vec::new(),
    };
    let mut older = serde_json::to_value(&account).expect("account maps");
    older
        .as_object_mut()
        .expect("account is a map")
        .remove("totals_complete")
        .expect("the key is present");
    let bytes = rmp_serde::to_vec_named(&older).expect("older account encodes");
    assert_eq!(
        decode::<Account>(&bytes).expect("older account decodes"),
        account
    );
}

#[test]
fn account_views_round_trip() {
    round_trip(&Account {
        balance: 100,
        equity: -5,
        total_mm: 10,
        total_im: 20,
        margin_ratio_bps: None,
        binding_scenario: vec![BindingOutcome {
            event_id: EventId(1),
            branch: Branch::No,
        }],
        fees_accrued: 3,
        volume_30d_micro_usdc: 4,
        cashout_equity: 90,
        positions: vec![PositionSummary {
            market: 1,
            side: Side::Buy,
            entry_price: 10,
            size: 2,
            position_epoch: Some(PositionEpoch(1)),
            upnl_now: None,
            mm_now: 1,
            im_now: 2,
            pnl_if_fires: 3,
            pnl_if_dies: -3,
            funding_since: 0,
            adl_score: 0,
            valuation_price: Some(12),
            book_restricted: None,
            stale: Some(SettlementReferenceUnavailable::Stale),
        }],
        unpriced: vec![UnpricedPosition {
            market: 3,
            side: Side::Sell,
            entry_price: 7,
            size: 1,
            reason: SettlementReferenceUnavailable::NoMark,
        }],
        totals_complete: false,
        orders: vec![Order {
            order_id: 42,
            market: 1,
            owner: Address([0x11; 20]),
            side: Side::Buy,
            price: 10,
            remaining_quantity: 3,
            original_quantity: Some(5),
            filled_quantity: 2,
            client_order_id: Some(99),
            created_ms: Some(1_700_000_000_000),
            post_only: true,
            reduce_only: false,
        }],
    });
    round_trip(&PositionSummary {
        market: 2,
        side: Side::Sell,
        entry_price: 4,
        size: 1,
        position_epoch: None,
        upnl_now: Some(-6),
        mm_now: 1,
        im_now: 2,
        pnl_if_fires: 0,
        pnl_if_dies: 0,
        funding_since: 0,
        adl_score: 0,
        valuation_price: Some(12),
        book_restricted: None,
        stale: None,
    });
    round_trip(&FinancialState {
        format: FinancialFormat(3),
        finalized_height: 9,
        finalized_time_ms: 99,
        accounts: vec![AccountLedger {
            owner: Address([3; 20]),
            balance: Some(1),
            fees_accrued: None,
            fee_override: Some(FeeOverride {
                taker_fee_bps: Some(4),
                maker_fee_bps: None,
            }),
            rolling_volume: Some(RollingVolume {
                last_update_ms: 5,
                volume_micro_usdc: 6,
            }),
            positions: vec![LedgerPosition {
                market: 1,
                side: Side::Sell,
                size: 3,
                entry_price: 7,
                entry_cost: 22,
                pending_funding: -2,
            }],
            fee_override_seq: Some(FeeOverrideSeq(1_765_000_000_000)),
        }],
        markets: Vec::new(),
        fee_pool_balance: Some(-1),
        insurance_pools: vec![InsurancePool {
            pool_id: 0,
            balance: None,
        }],
    });
}

#[test]
fn proposal_status_round_trips_with_payload() {
    round_trip(&ProposalStatus::Rejected {
        by: Address([4; 20]),
    });
    round_trip(&ProposalStatus::Expired {
        reason: ExpiryReason::Ttl,
    });
}

#[test]
fn proposal_page_round_trips() {
    let page = ProposalPage {
        items: vec![Proposal {
            proposal_id: ProposalId(1),
            status: ProposalStatus::Failed { code: 77 },
            registry_version: RegistryVersion(2),
            threshold: SignatureThreshold(3),
            proposer: Address([5; 20]),
            approvals: vec![Address([5; 20])],
            rejections: Vec::new(),
            created_height: 10,
            created_ms: 11,
            expiry_ms: 12,
            action_tag: 0x0F,
            action_canonical_bytes: vec![1, 2, 3],
            content_hash: Hash32([6; 32]),
        }],
        next_cursor: None,
    };
    round_trip(&page);
}

#[test]
fn oracle_permissions_round_trip() {
    round_trip(&OraclePermissions {
        market: 1,
        finalized_height: 10,
        permission: OraclePermission::Satisfied,
        certified: Some(CertifiedPrice {
            price: 100,
            provider_time_ms: 8,
        }),
        reason: None,
    });
    round_trip(&OraclePermissions {
        market: 1,
        finalized_height: 10,
        permission: OraclePermission::Unavailable,
        certified: None,
        reason: Some(OracleReason::SessionClosed),
    });
}

#[test]
fn journal_scope_and_continuation_round_trip_as_named_maps_and_bytes() {
    let scope = JournalScope {
        chain_id: Hash32([1; 32]),
        genesis_fingerprint: GenesisFingerprint([2; 32]),
        deployment_id: crate::bridge::DeploymentId::new([3; 32]),
        generation: JournalGeneration([4; 32]),
    };
    let bytes = encode(&scope).expect("scope encodes");
    assert_eq!(bytes.first(), Some(&fixmap(4)), "scope is a map");
    for key in [
        &b"chain_id"[..],
        b"genesis_fingerprint",
        b"deployment_id",
        b"generation",
    ] {
        assert!(
            bytes.windows(key.len()).any(|window| window == key),
            "{key:?} is a map key"
        );
    }
    assert_eq!(
        decode::<JournalScope>(&bytes).expect("scope decodes"),
        scope
    );

    let continuation = JournalContinuation(vec![0x01, 0xab, 0xcd]);
    let bytes = encode(&continuation).expect("continuation encodes");
    // bin8 is 0xc4, then the one-byte length, then the payload.
    let mut bin8 = vec![0xc4, 3];
    bin8.extend_from_slice(&[0x01, 0xab, 0xcd]);
    assert_eq!(
        bytes, bin8,
        "a continuation is a MessagePack bin, not an array of integers"
    );
    assert_eq!(
        decode::<JournalContinuation>(&bytes).expect("continuation decodes"),
        continuation
    );
}

#[test]
fn config_views_distinguish_absent_fund_limits_from_zero() {
    #[derive(serde::Serialize)]
    struct PreviousConfig {
        target_ratio_bps: u32,
        full_close_threshold: Ratio,
        partial_penalty_bps: u32,
        takeover_discount_bps: u32,
    }
    let bytes = rmp_serde::to_vec_named(&PreviousConfig {
        target_ratio_bps: 10_500,
        full_close_threshold: Ratio {
            numerator: 2,
            denominator: 3,
        },
        partial_penalty_bps: 100,
        takeover_discount_bps: 50,
    })
    .expect("previous config view encodes");
    let previous: LiquidationConfig = rmp_serde::from_slice(&bytes).expect("previous view decodes");
    assert_eq!(previous.fund_gross_limit_bps, None);
    assert_eq!(previous.fund_market_limit_bps, None);
    round_trip(&LiquidationConfig {
        fund_gross_limit_bps: Some(0),
        fund_market_limit_bps: Some(0),
        ..previous
    });
}

#[test]
fn configuration_views_round_trip() {
    round_trip(&LiquidationConfig {
        target_ratio_bps: 10_500,
        full_close_threshold: Ratio {
            numerator: 2,
            denominator: 3,
        },
        partial_penalty_bps: 100,
        takeover_discount_bps: 50,
        fund_gross_limit_bps: Some(10_000),
        fund_market_limit_bps: Some(5_000),
    });
    round_trip(&Upgrades {
        upgrades: vec![
            Upgrade {
                release: Some(EngineRelease { major: 9, minor: 0 }),
                status: UpgradeStatus::Activated {
                    activated_height: 50,
                },
            },
            Upgrade {
                release: None,
                status: UpgradeStatus::Scheduled {
                    target_height: 100,
                    successor_sha256: Hash32([7; 32]),
                },
            },
        ],
    });
    round_trip(&SignerRegistryInfo { registry: None });
    round_trip(&Funding {
        market: 1,
        funding_rate_bps: Some(0),
        cumulative_funding: Some(-4),
        last_funding_time_ms: None,
        mark_price_ewma: None,
        oracle_price: Some(5),
        funding_interval_ms: Some(3_600_000),
        max_funding_rate_bps: 100,
        funding_rate: Some(FundingRate(-1_250)),
    });
    round_trip(&Withdrawal {
        withdrawal_id: 1,
        owner: Address([8; 20]),
        amount: 5,
        solana_destination: SolanaAddress([9; 32]),
        status: WithdrawalStatus::Pending,
        request_height: 4,
        quarantined: true,
    });
}

#[test]
fn position_valuation_map_is_compatible_in_both_directions() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct LegacyPositionSummary {
        market: MarketId,
        side: Side,
        entry_price: u64,
        size: u64,
        position_epoch: Option<PositionEpoch>,
        upnl_now: Option<i64>,
        mm_now: u64,
        im_now: u64,
        pnl_if_fires: i64,
        pnl_if_dies: i64,
        funding_since: i64,
        adl_score: i64,
    }
    let legacy = LegacyPositionSummary {
        market: 7,
        side: Side::Buy,
        entry_price: 10_000,
        size: 1,
        position_epoch: Some(PositionEpoch(3)),
        upnl_now: Some(0),
        mm_now: 5,
        im_now: 10,
        pnl_if_fires: 0,
        pnl_if_dies: 0,
        funding_since: -2,
        adl_score: 0,
    };
    let old_bytes = encode(&legacy).expect("old position map encodes");
    let mut current: PositionSummary = decode(&old_bytes).expect("new reader accepts old map");
    assert_eq!(current.valuation_price, None, "missing price is not zero");
    assert_eq!(
        current.book_restricted, None,
        "missing restriction is not false"
    );
    current.valuation_price = Some(10_001);
    current.book_restricted = Some(true);
    let new_bytes = encode(&current).expect("new position map encodes");
    assert_eq!(
        decode::<LegacyPositionSummary>(&new_bytes).expect("old reader ignores new keys"),
        legacy
    );
    round_trip(&current);
}

#[test]
fn fee_override_seq_is_compatible_in_both_directions() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct LegacyAccountLedger {
        owner: Address,
        balance: Option<u64>,
        fees_accrued: Option<i64>,
        fee_override: Option<FeeOverride>,
        rolling_volume: Option<RollingVolume>,
        positions: Vec<LedgerPosition>,
    }
    let legacy = LegacyAccountLedger {
        owner: Address([3; 20]),
        balance: Some(1),
        fees_accrued: None,
        fee_override: Some(FeeOverride {
            taker_fee_bps: Some(4),
            maker_fee_bps: None,
        }),
        rolling_volume: None,
        positions: Vec::new(),
    };
    let old_bytes = encode(&legacy).expect("old account ledger encodes");
    let mut current: AccountLedger = decode(&old_bytes).expect("new reader accepts old map");
    assert_eq!(current.fee_override_seq, None, "a missing seq is not zero");
    current.fee_override_seq = Some(FeeOverrideSeq(7));
    let new_bytes = encode(&current).expect("new account ledger encodes");
    /// The key alone, decoded as an untyped value so its encoding shows.
    #[derive(Deserialize)]
    struct SeqKey {
        fee_override_seq: serde_json::Value,
    }
    let generic: SeqKey = decode(&new_bytes).expect("the seq key decodes untyped");
    assert_eq!(
        generic.fee_override_seq,
        serde_json::json!(7),
        "the seq is a bare integer under its key, not a one-element array"
    );
    assert_eq!(
        decode::<LegacyAccountLedger>(&new_bytes).expect("old reader ignores the new key"),
        legacy
    );
    round_trip(&current);
}

#[test]
fn legacy_position_array_cannot_be_extended() {
    let bytes = hex::decode(include_str!("../../vectors/responses/position_brief.hex").trim())
        .expect("frozen v1 position hex");
    let _: crate::query::PositionBrief =
        rmp_serde::from_slice(&bytes).expect("frozen position decodes");
    let mut row: Vec<serde_json::Value> =
        rmp_serde::from_slice(&bytes).expect("position is an array");
    row.extend([serde_json::json!(10_001), serde_json::json!(true)]);
    let extended = rmp_serde::to_vec(&row).expect("extended array encodes");
    assert!(
        rmp_serde::from_slice::<crate::query::PositionBrief>(&extended).is_err(),
        "appending fields would break v1 readers"
    );
}
