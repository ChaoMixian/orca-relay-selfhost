package relaycontract

// Port of cloud/packages/relay-contract/src/admission-budgets.ts.

// AdmissionBudgets mirrors RELAY_ADMISSION_BUDGETS.
type AdmissionBudgets struct {
	CloudRunConcurrency                  int64
	MaxPreAuthConnections                int64
	MaxPreAuthPerSource                  int64
	MaxPreAuthAttemptsPerSourcePerMinute int64
	ReservedHostControls                 int64
	ReservedHostDataSockets              int64
	MaxProcessQueuedBytes                int64
	// QueuedFrameOverheadBytes is charged per queued frame so empty frames still
	// count toward MaxProcessQueuedBytes.
	QueuedFrameOverheadBytes int64
	SpliceLowWaterBytes      int64
	SpliceHighWaterBytes     int64
	SpliceHardQueuedFrames   int64
	// SpliceHardQueuedBytes queues at least one maxFrameBytes frame or large
	// catalogs close backpressured splices with LIMIT_EXCEEDED.
	SpliceHardQueuedBytes int64
	SpliceWedgedTimeoutMs int64
}

// RELAY_ADMISSION_BUDGETS mirrors the TS constant object.
var RELAY_ADMISSION_BUDGETS = AdmissionBudgets{
	CloudRunConcurrency:                  900,
	MaxPreAuthConnections:                45,
	MaxPreAuthPerSource:                  4,
	MaxPreAuthAttemptsPerSourcePerMinute: 30,
	ReservedHostControls:                 100,
	ReservedHostDataSockets:              150,
	MaxProcessQueuedBytes:                64 * 1024 * 1024,
	QueuedFrameOverheadBytes:             64,
	SpliceLowWaterBytes:                  64 * 1024,
	SpliceHighWaterBytes:                 256 * 1024,
	SpliceHardQueuedFrames:               4_096,
	SpliceHardQueuedBytes:                8*1024*1024 + 256*1024,
	SpliceWedgedTimeoutMs:                10 * 1000,
}

// RelayCellConnectionHardCap is one of the hard-cap values.
type RelayCellConnectionHardCap int64

const (
	RelayCellConnectionHardCap600  RelayCellConnectionHardCap = 600
	RelayCellConnectionHardCap1000 RelayCellConnectionHardCap = 1_000
	RelayCellConnectionHardCap3000 RelayCellConnectionHardCap = 3_000
)

// RELAY_CELL_CONNECTION_HARD_CAPS mirrors the readonly tuple.
var RELAY_CELL_CONNECTION_HARD_CAPS = [...]RelayCellConnectionHardCap{
	RelayCellConnectionHardCap600,
	RelayCellConnectionHardCap1000,
	RelayCellConnectionHardCap3000,
}

// RELAY_CELL_CONNECTION_HARD_CAP mirrors the default hard cap.
const RELAY_CELL_CONNECTION_HARD_CAP RelayCellConnectionHardCap = 600

// IsRelayCellConnectionHardCap reports whether value is one of the hard caps.
func IsRelayCellConnectionHardCap(value int64) bool {
	for _, hardCap := range RELAY_CELL_CONNECTION_HARD_CAPS {
		if int64(hardCap) == value {
			return true
		}
	}
	return false
}

// CellAdmissionBounds is the admission-bounds shape.
type CellAdmissionBounds struct {
	HardCap                RelayCellConnectionHardCap
	SocketAdmissionCeiling int64
	MaxUnobservedBound     int64
}

// RelayCellAdmissionBounds mirrors relayCellAdmissionBounds.
func RelayCellAdmissionBounds(hardCap RelayCellConnectionHardCap) CellAdmissionBounds {
	return CellAdmissionBounds{
		HardCap:                hardCap,
		SocketAdmissionCeiling: int64(hardCap) - RELAY_ADMISSION_BUDGETS.ReservedHostControls,
		MaxUnobservedBound:     int64(hardCap) - RELAY_ADMISSION_BUDGETS.ReservedHostControls - 1,
	}
}

// Legacy/default bounds remain available for fixed-600 operational gates.
// RELAY_CELL_ADMISSION_BOUNDS mirrors the TS constant object.
var RELAY_CELL_ADMISSION_BOUNDS = RelayCellAdmissionBounds(RELAY_CELL_CONNECTION_HARD_CAP)

// RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND mirrors the TS constant.
var RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND = RelayCellAdmissionBounds(
	RELAY_CELL_CONNECTION_HARD_CAPS[len(RELAY_CELL_CONNECTION_HARD_CAPS)-1],
).MaxUnobservedBound

// CellPlacementCeiling stops short of the socket ceiling by the cell's own
// unobserved allowance.
func CellPlacementCeiling(
	connectionHardCap RelayCellConnectionHardCap,
	connectionUnobservedBound int64,
) int64 {
	return RelayCellAdmissionBounds(connectionHardCap).SocketAdmissionCeiling - connectionUnobservedBound
}

// HasAdmissionCapacityInput is the hasAdmissionCapacity input object.
type HasAdmissionCapacityInput struct {
	TotalRequests            int64
	PreAuthConnections       int64
	SourcePreAuthConnections int64
	TotalRequestCeiling      *int64
}

// HasAdmissionCapacity mirrors hasAdmissionCapacity.
func HasAdmissionCapacity(input HasAdmissionCapacityInput) bool {
	if input.PreAuthConnections >= RELAY_ADMISSION_BUDGETS.MaxPreAuthConnections {
		return false
	}
	if input.SourcePreAuthConnections >= RELAY_ADMISSION_BUDGETS.MaxPreAuthPerSource {
		return false
	}
	totalRequestCeiling := input.TotalRequestCeiling
	var ceiling int64
	if totalRequestCeiling != nil {
		ceiling = *totalRequestCeiling
	} else {
		ceiling = RELAY_ADMISSION_BUDGETS.CloudRunConcurrency -
			RELAY_ADMISSION_BUDGETS.ReservedHostControls -
			RELAY_ADMISSION_BUDGETS.ReservedHostDataSockets
	}
	return input.TotalRequests < ceiling
}
