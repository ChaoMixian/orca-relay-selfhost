package assignment

// Port of the assignment hot path from assignment-store.ts.

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type assignmentInventoryScope string

const (
	scopeNone                 assignmentInventoryScope = "none"
	scopeGeneral              assignmentInventoryScope = "general"
	scopeIsolated             assignmentInventoryScope = "isolated"
	scopeIsolatedOtherRegions assignmentInventoryScope = "isolated-other-regions"
	scopeAll                  assignmentInventoryScope = "all"
)

type isolatedReplacementTier string

const (
	tierSameRegion   isolatedReplacementTier = "same-region"
	tierOtherRegions isolatedReplacementTier = "other-regions"
)

type assignmentInventoryLockUnavailable struct{ scope assignmentInventoryScope }

func (e *assignmentInventoryLockUnavailable) Error() string { return "database_lock_unavailable" }

type assignmentIsolatedTierExhausted struct{ source CellRow }

func (e *assignmentIsolatedTierExhausted) Error() string { return "assignment_isolated_tier_exhausted" }

type assignmentInventoryScopeChanged struct{}

func (e *assignmentInventoryScopeChanged) Error() string { return "assignment_inventory_scope_changed" }

type isolatedPin struct {
	isolatedFrom CellRow
}

type assignmentRegionFull struct{ isolatedSource *CellRow }

func (e *assignmentRegionFull) Error() string { return "assignment_region_full" }

type assignmentCapacityExhausted struct{ rowEpoch int64 }

func (e *assignmentCapacityExhausted) Error() string { return "relay_capacity_exhausted" }

type pinnedCellAdmissionValue struct {
	state          CellAdmissionState
	rollIsolatedAt *int64
}

// Assign assigns or refreshes a host.
func (s *RelayAssignmentStore) Assign(ctx context.Context, identity AssignmentIdentity, preferredRegion *relaycontract.RelayRegion, placementRegion *relaycontract.RelayRegion, lockMode CellInventoryLockMode, step5 AssignOptions) (AssignedRelayAssignment, error) {
	if placementRegion == nil {
		if preferredRegion != nil {
			value := *preferredRegion
			placementRegion = &value
		} else {
			value := relaycontract.RELAY_DEFAULT_REGION
			placementRegion = &value
		}
	}
	sticky, err := s.assignStickyWithLockRetry(ctx, identity, lockMode, preferredRegion)
	if err != nil {
		return AssignedRelayAssignment{}, err
	}
	var isolatedFrom *CellRow
	if sticky != nil {
		if sticky.assignment != nil {
			return AssignedRelayAssignment{RelayAssignment: *sticky.assignment}, nil
		}
		isolatedFrom = sticky.isolatedFrom
	}
	reservedOn := func(reserved *RelayAssignment) *AssignedRelayAssignment {
		if isolatedFrom != nil {
			warnJSON(map[string]any{
				"event":          "orca_relay_sticky_replaced_off_isolated_cell",
				"fromCellId":     isolatedFrom.CellID,
				"fromRegion":     isolatedFrom.Region,
				"admissionState": string(rollIsolatedAdmission),
				"toCellId":       reserved.CellID,
				"region":         regionValueAny(reserved.Region),
				"via":            "reserve",
			})
		}
		return &AssignedRelayAssignment{RelayAssignment: *reserved, Placed: true}
	}
	bookReserve := func(book func() (*RelayAssignment, error)) (*AssignedRelayAssignment, error) {
		reserved, err := book()
		if err != nil {
			var pace *ReservePaceError
			if isolatedFrom == nil || !errors.As(err, &pace) {
				return nil, err
			}
			reserved = nil
		}
		if reserved == nil {
			return nil, nil
		}
		return reservedOn(reserved), nil
	}
	var booked *AssignedRelayAssignment
	if step5.PlaceFresh != nil {
		booked, err = bookReserve(step5.PlaceFresh)
		if err != nil {
			return AssignedRelayAssignment{}, err
		}
		if booked != nil {
			return *booked, nil
		}
	}
	hostRequested := step5.HostRequested && step5.EpochFloor != nil
	epochFloor := derefInt(step5.EpochFloor, 0)
	placeOnDatabase := func(keepRegion bool) (AssignedRelayAssignment, error) {
		s.assignmentMutex.Lock()
		defer s.assignmentMutex.Unlock()
		return s.assignWithLockRetry(ctx, identity, lockMode, preferredRegion, placementRegion, epochFloor, hostRequested, keepRegion)
	}
	placeOrSpill := func(skipOwnRegion bool) (AssignedRelayAssignment, error) {
		placed, err := placeOnDatabase(false)
		if err != nil {
			var capacity *assignmentCapacityExhausted
			if !errors.As(err, &capacity) || step5.ReserveSpill == nil {
				return AssignedRelayAssignment{}, err
			}
			spilled, spillErr := step5.ReserveSpill(ReserveSpillInput{SkipOwnRegion: skipOwnRegion, RowEpoch: capacity.rowEpoch})
			if spillErr != nil {
				return AssignedRelayAssignment{}, spillErr
			}
			if spilled == nil {
				return AssignedRelayAssignment{}, err
			}
			return *reservedOn(spilled), nil
		}
		return placed, nil
	}
	if step5.RegionReserve == nil {
		return placeOrSpill(false)
	}
	placed, err := placeOnDatabase(true)
	if err != nil {
		var regionFull *assignmentRegionFull
		if !errors.As(err, &regionFull) {
			return AssignedRelayAssignment{}, err
		}
		if isolatedFrom == nil {
			isolatedFrom = regionFull.isolatedSource
		}
	} else {
		return placed, nil
	}
	booked, err = bookReserve(step5.RegionReserve)
	if err != nil {
		return AssignedRelayAssignment{}, err
	}
	if booked != nil {
		return *booked, nil
	}
	return placeOrSpill(true)
}

type stickyResult struct {
	assignment   *RelayAssignment
	isolatedFrom *CellRow
}

func (s *RelayAssignmentStore) assignStickyWithLockRetry(ctx context.Context, identity AssignmentIdentity, lockMode CellInventoryLockMode, preferredRegion *relaycontract.RelayRegion) (*stickyResult, error) {
	return withAssignmentLockRetry(ctx, func(inventoryFirst bool) (*stickyResult, error) {
		return s.assignStickyOnce(ctx, identity, inventoryFirst, lockMode, preferredRegion)
	})
}

func withAssignmentLockRetry[T any](ctx context.Context, operation func(inventoryFirst bool) (T, error)) (T, error) {
	deadline := nowMillis() + assignmentLockRetryDeadlineMS
	inventoryFirst := false
	for {
		result, err := operation(inventoryFirst)
		if err == nil {
			return result, nil
		}
		if !isDatabaseLockUnavailable(err) || nowMillis() >= deadline {
			var zero T
			return zero, err
		}
		inventoryFirst = true
		waitForAssignmentLockRetry(deadline)
	}
}

func (s *RelayAssignmentStore) assignWithLockRetry(ctx context.Context, identity AssignmentIdentity, lockMode CellInventoryLockMode, preferredRegion *relaycontract.RelayRegion, placementRegion *relaycontract.RelayRegion, epochFloor int64, hostRequested, keepRegion bool) (AssignedRelayAssignment, error) {
	deadline := nowMillis() + assignmentLockRetryDeadlineMS
	scope := scopeNone
	for {
		assignment, err := s.assignOnce(ctx, identity, scope, lockMode, preferredRegion, placementRegion, epochFloor, hostRequested, keepRegion)
		if err == nil {
			return assignment, nil
		}
		var changed *assignmentInventoryScopeChanged
		if errors.As(err, &changed) {
			scope = scopeAll
			continue
		}
		var tier *assignmentIsolatedTierExhausted
		if errors.As(err, &tier) {
			if keepRegion && tier.source.Region == *placementRegion {
				return AssignedRelayAssignment{}, &assignmentRegionFull{isolatedSource: &tier.source}
			}
			scope = scopeIsolatedOtherRegions
			continue
		}
		var unavailable *assignmentInventoryLockUnavailable
		if !errors.As(err, &unavailable) || nowMillis() >= deadline {
			return AssignedRelayAssignment{}, err
		}
		scope = unavailable.scope
		waitForAssignmentLockRetry(deadline)
	}
}

func (s *RelayAssignmentStore) assignStickyOnce(ctx context.Context, identity AssignmentIdentity, inventoryFirst bool, lockMode CellInventoryLockMode, preferredRegion *relaycontract.RelayRegion) (*stickyResult, error) {
	now := s.now()
	if _, err := s.ReserveModeCells(ctx, s.database); err != nil {
		return nil, err
	}
	var result *stickyResult
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		pinnedCellID, err := s.pinnedCellID(ctx, transaction, identity)
		if err != nil {
			return err
		}
		var lockedCells []database.SqlRow
		if inventoryFirst && pinnedCellID != nil {
			lockedCells, err = s.lockCellRows(ctx, transaction, []string{*pinnedCellID}, lockMode, nil)
			if err != nil {
				return err
			}
		}
		var unlockedAdmission *pinnedCellAdmissionValue
		if pinnedCellID != nil {
			unlockedAdmission, err = s.pinnedCellAdmission(ctx, transaction, *pinnedCellID)
			if err != nil {
				return err
			}
		}
		pinIsLiveGeneral := lockedCells == nil && pinnedCellID != nil &&
			unlockedAdmission != nil && unlockedAdmission.state == CellAdmissionGeneral
		if pinIsLiveGeneral {
			live, err := s.cellIsLive(ctx, transaction, *pinnedCellID, now)
			if err != nil {
				return err
			}
			pinIsLiveGeneral = live
		}
		var waitMs *int64
		if pinIsLiveGeneral {
			waitMs = new(int64(stickyAssignmentRowWaitMS))
		}
		existing, err := s.assignmentRowOrBusy(ctx, transaction, identity, waitMs)
		if err != nil {
			return err
		}
		if existing == nil {
			result = &stickyResult{}
			return nil
		}
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, true)
		if err != nil {
			return err
		}
		if err := s.recordRegionPreference(ctx, transaction, identity, preferredRegion, now); err != nil {
			return err
		}
		existingCellID := sqlText(*existing, "cell_id")
		liveReserve, err := s.liveReserveCell(ctx, existingCellID, transaction, now)
		if err != nil {
			return err
		}
		if !liveReserve && relaycontract.MayNormallyReassign(activityRecord(*existing), now) {
			result = &stickyResult{}
			return nil
		}
		var pinnedAdmission *pinnedCellAdmissionValue
		if pinnedCellID != nil && existingCellID == *pinnedCellID {
			pinnedAdmission = unlockedAdmission
		} else {
			pinnedAdmission, err = s.pinnedCellAdmission(ctx, transaction, existingCellID)
			if err != nil {
				return err
			}
		}
		var admissionState *CellAdmissionState
		if pinnedAdmission != nil {
			admissionState = &pinnedAdmission.state
		}
		stranded, err := s.assignmentStrandedOnUnservedCell(ctx, transaction, identity, *existing, now, admissionState)
		if err != nil {
			return err
		}
		if stranded {
			result = &stickyResult{}
			return nil
		}
		isolated, err := s.incumbentCellIsolatedForRoll(ctx, transaction, identity, *existing, now, nil, pinnedAdmission)
		if err != nil {
			return err
		}
		if isolated {
			region, err := s.cellRegion(ctx, transaction, existingCellID)
			if err != nil {
				return err
			}
			result = &stickyResult{isolatedFrom: &CellRow{CellID: existingCellID, Region: region}}
			return nil
		}
		if lockedCells != nil && (pinnedCellID == nil || *pinnedCellID != existingCellID) {
			return errors.New("database_lock_unavailable")
		}
		hadControl := holdsControlLease(activityLeases, existingCellID, sqlInt(*existing, "assignment_epoch"))
		var currentRow *database.SqlRow
		if lockedCells != nil {
			for index := range lockedCells {
				if sqlText(lockedCells[index], "cell_id") == existingCellID {
					currentRow = &lockedCells[index]
					break
				}
			}
		} else if hadControl {
			rows, err := transaction.Query(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{existingCellID})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				currentRow = &rows[0]
			}
		} else {
			rows, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{existingCellID},
				database.RelayLockOptions{FailIfUnavailable: true})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				currentRow = &rows[0]
			}
		}
		if currentRow == nil {
			return errors.New("assigned_cell_missing")
		}
		if s.requireLiveCells {
			live, err := s.cellIsLive(ctx, transaction, existingCellID, now)
			if err != nil {
				return err
			}
			if !live {
				result = &stickyResult{}
				return nil
			}
		}
		leaseExpiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
		region, err := s.cellRegion(ctx, transaction, existingCellID)
		if err != nil {
			return err
		}
		if !hadControl {
			maybe, err := s.mayBeReserveCell(ctx, existingCellID, transaction)
			if err != nil {
				return err
			}
			if maybe {
				assignment := s.result(identity, *existing, cellRowFrom(*currentRow, region), leaseExpiresAt)
				result = &stickyResult{assignment: &assignment}
				return nil
			}
		}
		if !hadControl {
			headroom, err := s.cellHasConnectionHeadroom(ctx, transaction, existingCellID)
			if err != nil {
				return err
			}
			if !headroom {
				if requestUnits(*existing) == 0 {
					result = &stickyResult{}
					return nil
				}
				return errors.New("relay_connection_headroom_exhausted")
			}
		}
		if hadControl {
			if err := s.touchAssignment(ctx, transaction, identity, leaseExpiresAt, now); err != nil {
				return err
			}
		} else {
			if err := s.adjustCellReservationAtomically(ctx, transaction, existingCellID, 1); err != nil {
				return err
			}
			if err := s.adjustActivityCount(ctx, transaction, identity, ActivityControl, 1, leaseExpiresAt, now); err != nil {
				return err
			}
			if err := s.insertPendingControlLease(ctx, transaction, identity, existingCellID, sqlInt(*existing, "assignment_epoch"), now); err != nil {
				return err
			}
		}
		assignment := s.result(identity, *existing, cellRowFrom(*currentRow, region), leaseExpiresAt)
		result = &stickyResult{assignment: &assignment}
		return nil
	}, nil)
	return result, err
}

func (s *RelayAssignmentStore) assignmentStrandedOnUnservedCell(ctx context.Context, transaction database.RelayDatabase, identity AssignmentIdentity, existing database.SqlRow, now int64, admissionState *CellAdmissionState) (bool, error) {
	lastActivityAt := sqlInt(existing, "last_activity_at")
	if now < lastActivityAt+strandedMinGrantAgeMS || now >= lastActivityAt+strandedRecentActivityMS {
		return false, nil
	}
	var state *CellAdmissionState
	if admissionState != nil {
		value := *admissionState
		state = &value
	} else {
		admission, err := s.pinnedCellAdmission(ctx, transaction, sqlText(existing, "cell_id"))
		if err != nil {
			return false, err
		}
		if admission != nil {
			value := admission.state
			state = &value
		}
	}
	if state == nil || *state != CellAdmissionExistingOnly {
		return false, nil
	}
	maybe, err := s.mayBeReserveCell(ctx, sqlText(existing, "cell_id"), transaction)
	if err != nil {
		return false, err
	}
	if maybe {
		return false, nil
	}
	rows, err := transaction.Query(ctx,
		`SELECT COUNT(*) AS live FROM relay_assignment_activity_leases
         WHERE user_id = ? AND relay_host_id = ? AND expires_at > ?
           AND activity_id NOT LIKE 'control-pending:%'`,
		[]any{identity.UserID, identity.RelayHostID, now})
	if err != nil {
		return false, err
	}
	return len(rows) > 0 && sqlInt(rows[0], "live") == 0, nil
}

func (s *RelayAssignmentStore) assignOnce(ctx context.Context, identity AssignmentIdentity, inventoryScope assignmentInventoryScope, lockMode CellInventoryLockMode, preferredRegion, placementRegion *relaycontract.RelayRegion, epochFloor int64, hostRequested, keepRegion bool) (AssignedRelayAssignment, error) {
	now := s.now()
	if placementRegion == nil {
		value := relaycontract.RELAY_DEFAULT_REGION
		placementRegion = &value
	}
	retryScope := assignmentInventoryScope(inventoryScope)
	if retryScope == scopeNone {
		retryScope = scopeGeneral
	}
	if _, err := s.ReserveModeCells(ctx, s.database); err != nil {
		return AssignedRelayAssignment{}, err
	}
	var assignment AssignedRelayAssignment
	var events []string
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		events = nil
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, lockMode); err != nil {
			return err
		}
		tier := tierSameRegion
		if inventoryScope == scopeIsolatedOtherRegions {
			tier = tierOtherRegions
		}
		isolatedScope := inventoryScope == scopeIsolated || inventoryScope == scopeIsolatedOtherRegions
		var isolatedRetrySource *string
		if isolatedScope {
			pinned, err := s.pinnedCellID(ctx, transaction, identity)
			if err != nil {
				return err
			}
			isolatedRetrySource = pinned
		}
		var lockedCells []database.SqlRow
		var err error
		switch inventoryScope {
		case scopeAll:
			lockedCells, err = s.lockCellInventory(ctx, transaction, lockMode)
		case scopeGeneral:
			lockedCells, err = s.lockGeneralCellInventory(ctx, transaction, lockMode)
		default:
			if isolatedScope {
				var sourceID string
				if isolatedRetrySource != nil {
					sourceID = *isolatedRetrySource
				}
				lockedCells, err = s.lockIsolatedReplacementCells(ctx, transaction, sourceID, tier, lockMode)
			}
		}
		if err != nil {
			return err
		}
		existing, err := s.assignmentRowOrBusy(ctx, transaction, identity, nil)
		if err != nil {
			return err
		}
		dormant := existing == nil
		if !dormant {
			dormant = relaycontract.MayNormallyReassign(activityRecord(*existing), now)
			if dormant {
				liveReserve, err := s.liveReserveCell(ctx, sqlText(*existing, "cell_id"), transaction, now)
				if err != nil {
					return err
				}
				dormant = !liveReserve
			}
		}
		if dormant {
			retryScope = scopeGeneral
		} else if isolatedScope {
			retryScope = inventoryScope
		} else {
			retryScope = scopeAll
		}
		if (inventoryScope == scopeGeneral && !dormant) ||
			(isolatedScope && (existing == nil || dormant || isolatedRetrySource == nil || sqlText(*existing, "cell_id") != *isolatedRetrySource)) {
			return &assignmentInventoryScopeChanged{}
		}
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, true)
		if err != nil {
			return err
		}
		if err := s.recordRegionPreference(ctx, transaction, identity, preferredRegion, now); err != nil {
			return err
		}
		forcedDeadReassignment := false
		connectionHeadroomReassignment := false
		strandedReassignment := false
		var isolatedIncumbent *CellRow
		var isolatedTarget *CellRow
		type deadReserveSourceValue struct {
			cell    CellRow
			verdict DeadCellVerdict
		}
		var deadReserveSource *deadReserveSourceValue
		sourceRowSkipped := false
		if existing != nil && !dormant && inventoryScope != scopeAll {
			canMove, err := s.isolatedIncumbentMayMove(ctx, transaction, identity, *existing, now)
			if err != nil {
				return err
			}
			if requestUnits(*existing) <= leaseRequestUnits(activityLeases) && canMove {
				source, err := s.unlockedCell(ctx, transaction, sqlText(*existing, "cell_id"))
				if err != nil {
					return err
				}
				if tier == tierSameRegion {
					retryScope = scopeIsolated
				} else {
					retryScope = scopeIsolatedOtherRegions
				}
				if lockedCells == nil {
					lockedCells, err = s.lockIsolatedReplacementCells(ctx, transaction, source.CellID, tier, CellInventoryLockNoWait)
					if err != nil {
						return err
					}
				}
				mode := "prefer"
				if tier == tierSameRegion {
					mode = "require"
				}
				target, err := s.leastLoadedCell(ctx, transaction, lockedCells, source.Region, mode)
				if err != nil {
					return err
				}
				isolatedTarget = target
				if isolatedTarget == nil {
					if tier == tierSameRegion {
						return &assignmentIsolatedTierExhausted{source: source}
					}
					return &assignmentInventoryScopeChanged{}
				}
				isolatedIncumbent = &source
				sourceRowSkipped = true
			} else if isolatedScope {
				return &assignmentInventoryScopeChanged{}
			}
		}
		if existing != nil && !dormant && !sourceRowSkipped {
			if lockedCells == nil {
				lockedCells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
				if err != nil {
					return err
				}
			}
			admission, err := cellAdmissionStates(ctx, transaction)
			if err != nil {
				return err
			}
			var currentRow *database.SqlRow
			for index := range lockedCells {
				if sqlText(lockedCells[index], "cell_id") == sqlText(*existing, "cell_id") {
					currentRow = &lockedCells[index]
					break
				}
			}
			if currentRow == nil {
				return errors.New("assigned_cell_missing")
			}
			currentRegion, err := s.cellRegion(ctx, transaction, sqlText(*existing, "cell_id"))
			if err != nil {
				return err
			}
			current := cellRowFrom(*currentRow, currentRegion)
			strandedReassignment, err = s.assignmentStrandedOnUnservedCell(ctx, transaction, identity, *existing, now, nil)
			if err != nil {
				return err
			}
			currentIsLive := strandedReassignment || !s.requireLiveCells
			if !currentIsLive {
				currentIsLive, err = s.cellIsLive(ctx, transaction, current.CellID, now)
				if err != nil {
					return err
				}
			}
			isolatedNow, err := s.incumbentCellIsolatedForRoll(ctx, transaction, identity, *existing, now, admission, nil)
			if err != nil {
				return err
			}
			if !strandedReassignment && isolatedNow {
				restarted := false
				if !currentIsLive {
					restarted, err = s.isolatedCellRestartedSinceRoll(ctx, transaction, current.CellID, now)
					if err != nil {
						return err
					}
				}
				if currentIsLive || restarted {
					target, err := s.leastLoadedCell(ctx, transaction, lockedCells, current.Region, "require")
					if err != nil {
						return err
					}
					isolatedTarget = target
					if isolatedTarget != nil {
						isolatedIncumbent = &current
					} else {
						events = append(events, marshalFields(map[string]any{
							"event":  "orca_relay_sticky_replacement_deferred",
							"reason": "no_same_region_headroom",
							"cellId": current.CellID,
							"region": current.Region,
						}))
					}
				}
			}
			if !strandedReassignment && isolatedIncumbent == nil && currentIsLive {
				hadControl := holdsControlLease(activityLeases, current.CellID, sqlInt(*existing, "assignment_epoch"))
				if !hadControl {
					maybe, err := s.mayBeReserveCell(ctx, current.CellID, transaction)
					if err != nil {
						return err
					}
					if maybe {
						value := s.result(identity, *existing, current, now+relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs)
						assignment = AssignedRelayAssignment{RelayAssignment: value}
						return nil
					}
				}
				hasHeadroom := hadControl
				if !hasHeadroom {
					hasHeadroom, err = s.cellHasConnectionHeadroom(ctx, transaction, current.CellID)
					if err != nil {
						return err
					}
				}
				if hasHeadroom {
					leaseExpiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
					if hadControl {
						if err := s.touchAssignment(ctx, transaction, identity, leaseExpiresAt, now); err != nil {
							return err
						}
					} else {
						if err := s.adjustCellReservation(ctx, transaction, current.CellID, 1); err != nil {
							return err
						}
						if err := s.adjustActivityCount(ctx, transaction, identity, ActivityControl, 1, leaseExpiresAt, now); err != nil {
							return err
						}
						if err := s.insertPendingControlLease(ctx, transaction, identity, current.CellID, sqlInt(*existing, "assignment_epoch"), now); err != nil {
							return err
						}
					}
					value := s.result(identity, *existing, current, leaseExpiresAt)
					assignment = AssignedRelayAssignment{RelayAssignment: value}
					return nil
				}
				if requestUnits(*existing) > 0 {
					return errors.New("relay_connection_headroom_exhausted")
				}
				if admission[current.CellID] != CellAdmissionGeneral {
					return errors.New("relay_connection_headroom_exhausted")
				}
				connectionHeadroomReassignment = true
			}
			if !strandedReassignment && !connectionHeadroomReassignment && isolatedIncumbent == nil {
				fence, err := s.deadCellFenceRequirement(ctx, transaction, identity, current.CellID, sqlInt(*existing, "assignment_epoch"))
				if err != nil {
					return err
				}
				if fence.capped || fence.pinned {
					hasFence, err := s.cellHasCommittedFence(ctx, transaction, current.CellID, now)
					if err != nil {
						return err
					}
					if !hasFence {
						cause, err := s.homeCellUnavailableCause(ctx, transaction, current.CellID, now)
						if err != nil {
							return err
						}
						var verdict *DeadCellVerdict
						if hostRequested && !fence.pinned && cause == HomeCellUnheard {
							reserveCells, err := s.ReserveModeCells(ctx, transaction)
							if err != nil {
								return err
							}
							if reserveCells != nil && reserveCells[current.CellID] && s.deadCellVerdict != nil {
								verdict = s.deadCellVerdict(current.CellID, now)
							}
						}
						if verdict == nil || !verdict.Dead {
							return &RelayHomeCellUnavailableError{CellID: current.CellID, UnavailableCause: cause}
						}
						deadReserveSource = &deadReserveSourceValue{cell: current, verdict: *verdict}
					}
				}
				forcedDeadReassignment = true
			}
		}
		if lockedCells == nil {
			lockedCells, err = s.lockGeneralCellInventory(ctx, transaction, CellInventoryLockNoWait)
			if err != nil {
				return err
			}
		}
		var target *CellRow
		if isolatedTarget != nil {
			target = isolatedTarget
		} else {
			mode := "prefer"
			if keepRegion {
				mode = "require"
			}
			target, err = s.leastLoadedCell(ctx, transaction, lockedCells, *placementRegion, mode)
			if err != nil {
				return err
			}
		}
		if target == nil {
			if keepRegion {
				return &assignmentRegionFull{}
			}
			rowEpoch := int64(0)
			if existing != nil {
				rowEpoch = sqlInt(*existing, "assignment_epoch")
			}
			return &assignmentCapacityExhausted{rowEpoch: rowEpoch}
		}
		if deadReserveSource != nil {
			events = append(events, marshalFields(map[string]any{
				"event":         "orca_relay_dead_reserve_cell_host_replaced",
				"fromCellId":    deadReserveSource.cell.CellID,
				"toCellId":      target.CellID,
				"region":        target.Region,
				"fleetFailing":  deadReserveSource.verdict.FleetFailing,
				"fleetPolled":   deadReserveSource.verdict.FleetPolled,
				"regionFailing": deadReserveSource.verdict.RegionFailing,
				"regionPolled":  deadReserveSource.verdict.RegionPolled,
			}))
		}
		if isolatedIncumbent != nil {
			events = append(events, marshalFields(map[string]any{
				"event":          "orca_relay_sticky_replaced_off_isolated_cell",
				"fromCellId":     isolatedIncumbent.CellID,
				"fromRegion":     isolatedIncumbent.Region,
				"admissionState": string(rollIsolatedAdmission),
				"toCellId":       target.CellID,
				"region":         target.Region,
			}))
		}
		deletesLeases := forcedDeadReassignment || strandedReassignment
		keptLeases := activityLeases
		if deletesLeases {
			keptLeases = nil
		}
		if existing != nil {
			unbackedUnits := requestUnits(*existing) - leaseRequestUnits(activityLeases)
			if unbackedUnits > 0 {
				if err := s.adjustCellReservation(ctx, transaction, sqlText(*existing, "cell_id"), -unbackedUnits); err != nil {
					return err
				}
			}
			if deletesLeases {
				for cellID, units := range leaseUnitsByCell(activityLeases) {
					if err := s.adjustCellReservation(ctx, transaction, cellID, -units); err != nil {
						return err
					}
				}
				if _, err := transaction.Query(ctx,
					`DELETE FROM relay_assignment_activity_leases
             WHERE user_id = ? AND relay_host_id = ?`,
					[]any{identity.UserID, identity.RelayHostID}); err != nil {
					return err
				}
			}
		}
		if err := s.adjustCellReservation(ctx, transaction, target.CellID, 1); err != nil {
			return err
		}
		rowEpoch := int64(0)
		if existing != nil {
			rowEpoch = sqlInt(*existing, "assignment_epoch")
		}
		assignmentEpoch := maxInt64(rowEpoch, epochFloor) + 1
		counts := activityCountsOf(keptLeases)
		counts.Control++
		leaseExpiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
		maxExpiry := leaseExpiresAt
		for _, lease := range keptLeases {
			if expiry := sqlInt(lease, "expires_at"); expiry > maxExpiry {
				maxExpiry = expiry
			}
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignments
         (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at,
          last_activity_at, reserved_controls, reserved_splices, reserved_invites,
          pending_installs, pending_confirmations, migration_leases)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
           cell_id = excluded.cell_id,
           assignment_epoch = excluded.assignment_epoch,
           lease_expires_at = excluded.lease_expires_at,
           last_activity_at = excluded.last_activity_at,
           reserved_controls = excluded.reserved_controls,
           reserved_splices = excluded.reserved_splices,
           reserved_invites = excluded.reserved_invites,
           pending_installs = excluded.pending_installs,
           pending_confirmations = excluded.pending_confirmations,
           migration_leases = excluded.migration_leases`,
			[]any{identity.UserID, identity.RelayHostID, target.CellID, assignmentEpoch,
				maxExpiry, now, counts.Control, counts.Splice, counts.Invite,
				counts.Install, counts.Confirmation, counts.Migration}); err != nil {
			return err
		}
		if existing != nil {
			if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, sqlText(*existing, "cell_id"), sqlInt(*existing, "assignment_epoch"), now); err != nil {
				return err
			}
		}
		if err := s.insertPendingControlLease(ctx, transaction, identity, target.CellID, assignmentEpoch, now); err != nil {
			return err
		}
		region := target.Region
		assignment = AssignedRelayAssignment{RelayAssignment: RelayAssignment{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			CellID: target.CellID, CellURL: target.CellURL,
			AssignmentEpoch: assignmentEpoch, LeaseExpiresAt: leaseExpiresAt, Region: &region,
		}, Placed: true}
		return nil
	}, nil)
	if err != nil {
		if isDatabaseLockUnavailable(err) {
			return AssignedRelayAssignment{}, &assignmentInventoryLockUnavailable{scope: retryScope}
		}
		return AssignedRelayAssignment{}, err
	}
	for _, event := range events {
		warnLine(event)
	}
	return assignment, nil
}

func (s *RelayAssignmentStore) serializeAssignment(operation func() error) error {
	s.assignmentMutex.Lock()
	defer s.assignmentMutex.Unlock()
	return operation()
}

func (s *RelayAssignmentStore) pinnedCellID(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity) (*string, error) {
	rows, err := db.Query(ctx,
		`SELECT cell_id FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	value := sqlText(rows[0], "cell_id")
	return &value, nil
}

func (s *RelayAssignmentStore) pinnedCellAdmission(ctx context.Context, db database.RelayDatabase, cellID string) (*pinnedCellAdmissionValue, error) {
	rows, err := db.Query(ctx,
		`SELECT admission_state, roll_isolated_at FROM relay_cell_admission WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 || !isCellAdmissionState(rows[0]["admission_state"]) {
		return nil, nil
	}
	state, err := parseCellAdmissionState(rows[0]["admission_state"].(string))
	if err != nil {
		return nil, nil
	}
	return &pinnedCellAdmissionValue{state: state, rollIsolatedAt: optionalSQLInt(rows[0], "roll_isolated_at")}, nil
}

func (s *RelayAssignmentStore) isolatedIncumbentMayMove(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, existing database.SqlRow, now int64) (bool, error) {
	cellID := sqlText(existing, "cell_id")
	pinned, err := s.pinnedCellAdmission(ctx, db, cellID)
	if err != nil {
		return false, err
	}
	var state *CellAdmissionState
	if pinned != nil {
		value := pinned.state
		state = &value
	}
	stranded, err := s.assignmentStrandedOnUnservedCell(ctx, db, identity, existing, now, state)
	if err != nil || stranded {
		return false, err
	}
	isolated, err := s.incumbentCellIsolatedForRoll(ctx, db, identity, existing, now, nil, pinned)
	if err != nil || !isolated {
		return false, err
	}
	live, err := s.cellIsLive(ctx, db, cellID, now)
	if err != nil {
		return false, err
	}
	if live {
		return true, nil
	}
	return s.isolatedCellRestartedSinceRoll(ctx, db, cellID, now)
}

func (s *RelayAssignmentStore) unlockedCell(ctx context.Context, db database.RelayDatabase, cellID string) (CellRow, error) {
	rows, err := db.Query(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return CellRow{}, err
	}
	if len(rows) == 0 {
		return CellRow{}, errors.New("assigned_cell_missing")
	}
	region, err := s.cellRegion(ctx, db, cellID)
	if err != nil {
		return CellRow{}, err
	}
	return cellRowFrom(rows[0], region), nil
}

func (s *RelayAssignmentStore) leastLoadedCell(ctx context.Context, db database.RelayDatabase, rows []database.SqlRow, preferredRegion relaycontract.RelayRegion, regionMode string) (*CellRow, error) {
	regionRows, err := db.Query(ctx, `SELECT cell_id, region FROM relay_cell_regions`, nil)
	if err != nil {
		return nil, err
	}
	regions := make(map[string]relaycontract.RelayRegion, len(regionRows))
	for _, row := range regionRows {
		region, err := relayRegion(row, "region")
		if err != nil {
			return nil, err
		}
		regions[sqlText(row, "cell_id")] = region
	}
	admission, err := cellAdmissionStates(ctx, db)
	if err != nil {
		return nil, err
	}
	var runtimeLoad map[string]int64
	if s.requireLiveCells {
		runtimeRows, err := db.Query(ctx,
			`SELECT cell_id, observed_requests FROM relay_cell_runtime
               WHERE ready = ? AND last_heartbeat_at > ?`,
			[]any{1, s.now() - s.heartbeatTTLMs})
		if err != nil {
			return nil, err
		}
		runtimeLoad = make(map[string]int64, len(runtimeRows))
		for _, row := range runtimeRows {
			runtimeLoad[sqlText(row, "cell_id")] = sqlInt(row, "observed_requests")
		}
	}
	headroom, err := s.connectionHeadroomByCell(ctx, db, nil)
	if err != nil {
		return nil, err
	}
	reserveCells, err := s.ReserveModeCells(ctx, db)
	if err != nil {
		return nil, err
	}
	if reserveCells == nil {
		s.reserveModeMutex.Lock()
		if s.reserveModeRead != nil {
			reserveCells = s.reserveModeRead.cells
		}
		s.reserveModeMutex.Unlock()
		if reserveCells == nil {
			reserveCells = map[string]bool{}
		}
	}
	type rankedCell struct {
		row       database.SqlRow
		cellID    string
		loadRatio float64
	}
	ranked := make([]rankedCell, 0)
	for _, row := range rows {
		cellID := sqlText(row, "cell_id")
		if (reserveCells[cellID] && !s.reserveCellAdmitsDatabase(cellID)) ||
			admission[cellID] != CellAdmissionGeneral ||
			sqlInt(row, "reserved_requests") >= sqlInt(row, "capacity_requests") {
			continue
		}
		if runtimeLoad != nil {
			if _, present := runtimeLoad[cellID]; !present {
				continue
			}
		}
		if value, present := headroom[cellID]; present && !value {
			continue
		}
		observed := sqlInt(row, "observed_requests")
		if runtimeLoad != nil {
			observed = runtimeLoad[cellID]
		}
		capacity := sqlInt(row, "capacity_requests")
		loadRatio := float64(sqlInt(row, "reserved_requests")+observed) / float64(capacity)
		ranked = append(ranked, rankedCell{row: row, cellID: cellID, loadRatio: loadRatio})
	}
	sort.SliceStable(ranked, func(left, right int) bool {
		if ranked[left].loadRatio != ranked[right].loadRatio {
			return ranked[left].loadRatio < ranked[right].loadRatio
		}
		return ranked[left].cellID < ranked[right].cellID
	})
	preferred := make([]rankedCell, 0)
	for _, candidate := range ranked {
		region, present := regions[candidate.cellID]
		if !present {
			region = relaycontract.RELAY_DEFAULT_REGION
		}
		if region == preferredRegion {
			preferred = append(preferred, candidate)
		}
	}
	pool := ranked
	if regionMode == "require" || len(preferred) > 0 {
		pool = preferred
	}
	if len(pool) == 0 {
		return nil, nil
	}
	selected := pool[0]
	if s.placementLoadBand != nil {
		loadCandidates := make([]LoadBandCandidate, len(pool))
		for index, candidate := range pool {
			loadCandidates[index] = LoadBandCandidate{CellID: candidate.cellID, LoadRatio: candidate.loadRatio}
		}
		picked, ok := s.placementLoadBand.Pick(loadCandidates, s.now())
		if !ok {
			return nil, nil
		}
		for _, candidate := range pool {
			if candidate.cellID == picked.CellID {
				selected = candidate
				break
			}
		}
	}
	region, present := regions[selected.cellID]
	if !present {
		region = relaycontract.RELAY_DEFAULT_REGION
	}
	value := cellRowFrom(selected.row, region)
	return &value, nil
}

func (s *RelayAssignmentStore) lockCellInventory(ctx context.Context, db database.RelayDatabase, mode CellInventoryLockMode) ([]database.SqlRow, error) {
	return db.QueryLocked(ctx, `SELECT * FROM relay_cells ORDER BY cell_id ASC`, nil, cellInventoryLockOptions(mode))
}

func (s *RelayAssignmentStore) lockCellRows(ctx context.Context, db database.RelayDatabase, cellIDs []string, mode CellInventoryLockMode, holdSite *database.CellLockHoldSite) ([]database.SqlRow, error) {
	distinct := make([]string, 0, len(cellIDs))
	seen := make(map[string]bool)
	for _, cellID := range cellIDs {
		if !seen[cellID] {
			seen[cellID] = true
			distinct = append(distinct, cellID)
		}
	}
	options := cellInventoryLockOptions(mode)
	options.MeasureHoldMs = false
	if holdSite != nil {
		options.MeasureHoldMs = true
		options.HoldSite = *holdSite
	}
	placeholders := make([]string, len(distinct))
	params := make([]any, len(distinct))
	for index, cellID := range distinct {
		placeholders[index] = "?"
		params[index] = cellID
	}
	return db.QueryLocked(ctx,
		`SELECT * FROM relay_cells WHERE cell_id IN (`+strings.Join(placeholders, ", ")+`)
       ORDER BY cell_id ASC`, params, options)
}

func (s *RelayAssignmentStore) lockControlConnectionReservations(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, mode CellInventoryLockMode) error {
	options := cellInventoryLockOptions(mode)
	options.MeasureHoldMs = false
	_, err := db.QueryLocked(ctx,
		`SELECT reservation_id FROM relay_control_connection_reservations
       WHERE user_id = ? AND relay_host_id = ? ORDER BY reservation_id ASC`,
		[]any{identity.UserID, identity.RelayHostID}, options)
	return err
}

func (s *RelayAssignmentStore) lockGeneralCellInventory(ctx context.Context, db database.RelayDatabase, mode CellInventoryLockMode) ([]database.SqlRow, error) {
	return db.QueryLocked(ctx,
		`SELECT * FROM relay_cells
       WHERE cell_id IN (
         SELECT cell_id FROM relay_cell_admission WHERE admission_state = 'general'
       )
       ORDER BY cell_id ASC`, nil, cellInventoryLockOptions(mode))
}

func (s *RelayAssignmentStore) lockIsolatedReplacementCells(ctx context.Context, db database.RelayDatabase, sourceCellID string, tier isolatedReplacementTier, mode CellInventoryLockMode) ([]database.SqlRow, error) {
	if sourceCellID == "" {
		return nil, &assignmentInventoryScopeChanged{}
	}
	sourceRegion, err := s.cellRegion(ctx, db, sourceCellID)
	if err != nil {
		return nil, err
	}
	operator := "="
	if tier == tierOtherRegions {
		operator = "<>"
	}
	candidates, err := db.Query(ctx,
		`SELECT admission.cell_id FROM relay_cell_admission admission
       LEFT JOIN relay_cell_regions region ON region.cell_id = admission.cell_id
       WHERE admission.admission_state = 'general' AND admission.cell_id <> ?
         AND COALESCE(region.region, ?) `+operator+` ?`,
		[]any{sourceCellID, relaycontract.RELAY_DEFAULT_REGION, sourceRegion})
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		if tier == tierSameRegion {
			return nil, &assignmentIsolatedTierExhausted{source: CellRow{CellID: sourceCellID, Region: sourceRegion}}
		}
		return nil, &assignmentInventoryScopeChanged{}
	}
	cellIDs := make([]string, len(candidates))
	for index, row := range candidates {
		cellIDs[index] = sqlText(row, "cell_id")
	}
	site := database.CellLockHoldIsolatedReplacement
	return s.lockCellRows(ctx, db, cellIDs, mode, &site)
}

func (s *RelayAssignmentStore) cellIsLive(ctx context.Context, db database.RelayDatabase, cellID string, now int64) (bool, error) {
	if !s.requireLiveCells {
		return true, nil
	}
	rows, err := db.Query(ctx,
		`SELECT cell.cell_id FROM relay_cells cell
       JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       WHERE cell.cell_id = ? AND runtime.ready = ? AND runtime.last_heartbeat_at > ?`,
		[]any{cellID, 1, now - s.heartbeatTTLMs})
	if err != nil {
		return false, err
	}
	return len(rows) == 1, nil
}

func (s *RelayAssignmentStore) isolatedCellRestartedSinceRoll(ctx context.Context, db database.RelayDatabase, cellID string, now int64) (bool, error) {
	rows, err := db.Query(ctx,
		`SELECT runtime.started_at, runtime.last_heartbeat_at, admission.roll_isolated_at,
           CASE WHEN EXISTS (
             SELECT 1 FROM relay_cell_connection_limits limits WHERE limits.cell_id = runtime.cell_id
           ) THEN 1 ELSE 0 END AS capped,
           CASE WHEN connections.cell_incarnation = runtime.cell_incarnation
             AND connections.total_connections = 0 AND connections.in_flight_connections = 0
           THEN 1 ELSE 0 END AS holds_nothing
         FROM relay_cell_runtime runtime
         JOIN relay_cell_admission admission ON admission.cell_id = runtime.cell_id
         LEFT JOIN relay_cell_connection_runtime connections
           ON connections.cell_id = runtime.cell_id
         WHERE runtime.cell_id = ?`, []any{cellID})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	row := rows[0]
	rollIsolatedAt := optionalSQLInt(row, "roll_isolated_at")
	return rollIsolatedAt != nil &&
		sqlInt(row, "started_at") > *rollIsolatedAt &&
		sqlInt(row, "last_heartbeat_at") > now-s.heartbeatTTLMs &&
		(sqlInt(row, "capped") == 0 || sqlInt(row, "holds_nothing") == 1), nil
}

func (s *RelayAssignmentStore) incumbentCellIsolatedForRoll(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, existing database.SqlRow, now int64, admission map[string]CellAdmissionState, pinnedAdmission *pinnedCellAdmissionValue) (bool, error) {
	cellID := sqlText(existing, "cell_id")
	if admission != nil && admission[cellID] != rollIsolatedAdmission {
		return false, nil
	}
	pinned := pinnedAdmission
	if pinned == nil {
		var err error
		pinned, err = s.pinnedCellAdmission(ctx, db, cellID)
		if err != nil {
			return false, err
		}
	}
	if !rollIsolationIsCurrent(pinned, now) {
		return false, nil
	}
	if sqlInt(existing, "migration_leases") > 0 {
		return false, nil
	}
	rows, err := db.Query(ctx,
		`SELECT COUNT(*) AS open FROM relay_assignment_migrations
         WHERE user_id = ? AND relay_host_id = ?
           AND completed_at IS NULL AND aborted_at IS NULL`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return false, err
	}
	return len(rows) > 0 && sqlInt(rows[0], "open") == 0, nil
}

func rollIsolationIsCurrent(admission *pinnedCellAdmissionValue, now int64) bool {
	return admission != nil && admission.state == rollIsolatedAdmission &&
		admission.rollIsolatedAt != nil && now-*admission.rollIsolatedAt < rollIsolationStampMaxAgeMS
}

func (s *RelayAssignmentStore) result(identity AssignmentIdentity, row database.SqlRow, cellRow CellRow, leaseExpiresAt int64) RelayAssignment {
	region := cellRow.Region
	return RelayAssignment{
		UserID: identity.UserID, RelayHostID: identity.RelayHostID,
		CellID: cellRow.CellID, CellURL: cellRow.CellURL,
		AssignmentEpoch: sqlInt(row, "assignment_epoch"),
		LeaseExpiresAt:  leaseExpiresAt,
		Region:          &region,
	}
}

func cellRowFrom(row database.SqlRow, region relaycontract.RelayRegion) CellRow {
	return CellRow{CellID: sqlText(row, "cell_id"), CellURL: sqlText(row, "cell_url"), Region: region}
}

func regionValueAny(region *relaycontract.RelayRegion) any {
	if region == nil {
		return nil
	}
	return string(*region)
}
