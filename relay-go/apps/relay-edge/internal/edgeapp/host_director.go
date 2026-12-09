package edgeapp

// Port of cloud/apps/relay-edge/src/host-relay-director.ts.

import "strconv"

const DIRECTOR_URL_KEY = "directorCellUrl"

// DirectorAssignAnswer is the host object's assign answer.
type DirectorAssignAnswer struct {
	Outcome         string
	CellURL         string
	AssignmentEpoch int64
}

// DirectorVerifyAnswer is the host object's verify answer.
type DirectorVerifyAnswer struct {
	Outcome         string
	CellURL         string
	AssignmentEpoch int64
}

func (h *HostRelay) pushedLocked() bool {
	if h.db == nil {
		return false
	}
	rows, err := h.db.DB.Query(contextBackground(), "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'edge_assignment'", nil)
	if err != nil || len(rows) == 0 {
		return false
	}
	rows, err = h.db.DB.Query(contextBackground(), "SELECT 1 FROM edge_assignment WHERE id = 1", nil)
	return err == nil && len(rows) > 0
}

func (h *HostRelay) directorAssignLocked(ask DirectorAsk) DirectorAssignAnswer {
	config := h.configLocked()
	if config.Backend != backendObject {
		return DirectorAssignAnswer{Outcome: "unavailable"}
	}
	if err := h.ensureStoreLocked(); err != nil {
		return DirectorAssignAnswer{Outcome: "unavailable"}
	}
	var handed string
	handedFound, _ := h.db.KVGet(DIRECTOR_URL_KEY, &handed)
	var handedPtr *string
	if handedFound {
		handedPtr = &handed
	}
	current := h.store.Assignment()
	plan := planDirectorAssign(current, handedPtr, h.store.Frozen(nowMs()), config.CellID, ask)
	if plan.Outcome != "assign" {
		return DirectorAssignAnswer{Outcome: plan.Outcome}
	}
	if !handedFound || current == nil || current.UserID != ask.UserID {
		var previous *string
		if current != nil {
			previous = &current.UserID
		}
		h.queueUserIndexLocked(ask.RelayHostID, userIndexOps(ask.UserID, previous))
	}
	if plan.Write != nil {
		body := AssignBody{
			UserID:          ask.UserID,
			RelayHostID:     ask.RelayHostID,
			CellID:          config.CellID,
			AssignmentEpoch: plan.AssignmentEpoch,
		}
		if plan.Write.Wipe {
			empty := []DeviceRow{}
			body.Devices = &empty
		}
		result, err := h.store.ApplyAssignment(body, nowMs())
		if err != nil || result.Outcome != "applied" {
			return DirectorAssignAnswer{Outcome: "unavailable"}
		}
	}
	if !handedFound || handed != ask.CellURL {
		_ = h.db.KVPut(DIRECTOR_URL_KEY, ask.CellURL)
	}
	h.rescheduleLocked()
	return DirectorAssignAnswer{Outcome: "assigned", CellURL: ask.CellURL, AssignmentEpoch: plan.AssignmentEpoch}
}

func (h *HostRelay) directorVerifyLocked(body VerifyBody, fallbackCellURL string) DirectorVerifyAnswer {
	config := h.configLocked()
	if config.Backend != backendObject || !h.pushedLocked() || !verifiesHere(h.store, config.CellID, body.RelayHostID) {
		return DirectorVerifyAnswer{Outcome: "not_here"}
	}
	result := verifyCredential(h.store, config.CellID, body)
	if result.Outcome != "verified" {
		return DirectorVerifyAnswer{Outcome: result.Outcome}
	}
	var handed string
	cellURL := fallbackCellURL
	if found, _ := h.db.KVGet(DIRECTOR_URL_KEY, &handed); found {
		cellURL = handed
	}
	return DirectorVerifyAnswer{Outcome: "verified", CellURL: cellURL, AssignmentEpoch: result.AssignmentEpoch}
}

func (h *HostRelay) queueUserIndexLocked(relayHostID string, ops map[string]UserIndexOp) {
	if directorConfig(h.env) == nil {
		return
	}
	pending := &UserIndexPending{}
	if found, _ := h.db.KVGet(USER_INDEX_PENDING_KEY, pending); !found {
		pending = nil
	}
	merged := mergePending(pending, relayHostID, ops, nowMs())
	_ = h.db.KVPut(USER_INDEX_PENDING_KEY, merged)
}

func (h *HostRelay) flushUserIndexLocked(now int64) {
	if directorConfig(h.env) == nil {
		return
	}
	pending := &UserIndexPending{}
	if found, _ := h.db.KVGet(USER_INDEX_PENDING_KEY, pending); !found || pending.RetryAt > now {
		return
	}
	acked := map[string]UserIndexOp{}
	for userID, op := range pending.Ops {
		if h.env.DisableUserHosts || h.env.Objects == nil {
			break
		}
		index := h.env.Objects.UserHosts(userID)
		var err error
		if op == UserIndexAdd {
			err = index.Add(pending.RelayHostID, now)
		} else {
			err = index.Remove(pending.RelayHostID)
		}
		if err == nil {
			acked[userID] = op
		}
	}
	failed := false
	for userID, op := range pending.Ops {
		if acked[userID] != op {
			failed = true
			break
		}
	}
	label := "ok"
	if failed {
		if h.env.DisableUserHosts || h.env.Objects == nil {
			label = "unbound"
		} else {
			label = "retry"
		}
	}
	metric(h.env, metricUserIndex, 1, label, nil, "", "")
	latest := &UserIndexPending{}
	if found, _ := h.db.KVGet(USER_INDEX_PENDING_KEY, latest); !found {
		return
	}
	remaining := map[string]UserIndexOp{}
	for userID, op := range latest.Ops {
		if latest.RelayHostID == pending.RelayHostID && acked[userID] == op {
			continue
		}
		remaining[userID] = op
	}
	if len(remaining) == 0 {
		_ = h.db.KVDelete(USER_INDEX_PENDING_KEY)
		return
	}
	if failed {
		updated := afterFailure(*latest, remaining, now)
		_ = h.db.KVPut(USER_INDEX_PENDING_KEY, updated)
		return
	}
	latest.Ops = remaining
	_ = h.db.KVPut(USER_INDEX_PENDING_KEY, latest)
}

func directorRefusalLabel(value any) string {
	if refusal, ok := value.(ReplayRefusal); ok {
		return refusal.Outcome
	}
	return ""
}

func strconvInt(value int64) string { return strconv.FormatInt(value, 10) }

// DirectorAssign is the client-facing assign call.
func (h *HostRelay) DirectorAssign(ask DirectorAsk) DirectorAssignAnswer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.directorAssignLocked(ask)
}

// DirectorVerify is the client-facing resolve/verify call.
func (h *HostRelay) DirectorVerify(body VerifyBody, fallbackCellURL string) DirectorVerifyAnswer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.directorVerifyLocked(body, fallbackCellURL)
}
