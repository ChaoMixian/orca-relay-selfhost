package relaycontract

// Port of cloud/packages/relay-contract/src/resume-confirmation-contract.ts.

// ConfirmableResumeTuple is the durable tuple a resume confirmation refers to.
type ConfirmableResumeTuple struct {
	BasisConnID               string
	OwningControlGeneration   int64
	RelayDeviceID             string
	AcceptedCredentialVersion int64
	AcceptedAs                string
	ConfirmDeadline           int64
}

// ParseConfirmableResumeTuple parses ConfirmableResumeTupleSchema.
func ParseConfirmableResumeTuple(raw []byte) (ConfirmableResumeTuple, error) {
	var out ConfirmableResumeTuple
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"basisConnId", "owningControlGeneration", "relayDeviceId",
		"acceptedCredentialVersion", "acceptedAs", "confirmDeadline",
	); err != nil {
		return out, err
	}
	if out.BasisConnID, err = obj.requiredString("basisConnId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.OwningControlGeneration, err = obj.requiredInt("owningControlGeneration", validateGeneration); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.AcceptedCredentialVersion, err = obj.requiredInt("acceptedCredentialVersion", validatePositiveInt); err != nil {
		return out, err
	}
	if out.AcceptedAs, err = obj.requiredString("acceptedAs", parseAcceptedAs); err != nil {
		return out, err
	}
	if out.ConfirmDeadline, err = obj.requiredInt("confirmDeadline", validateEpochMs); err != nil {
		return out, err
	}
	return out, nil
}

// ResumeConfirmationCommitOutcome mirrors RESUME_CONFIRMATION_COMMIT_OUTCOME.
type ResumeConfirmationCommitOutcome string

const (
	ResumeConfirmationRenewCurrent         ResumeConfirmationCommitOutcome = "renew-current"
	ResumeConfirmationReturnUnchangedGrace ResumeConfirmationCommitOutcome = "return-unchanged-grace"
	ResumeConfirmationRejectRetired        ResumeConfirmationCommitOutcome = "reject-retired"
	ResumeConfirmationRejectExpired        ResumeConfirmationCommitOutcome = "reject-expired"
	ResumeConfirmationRejectRevoked        ResumeConfirmationCommitOutcome = "reject-revoked"
)

// ResumeConfirmationCommitOutcomes mirrors the TS constant object.
type ResumeConfirmationCommitOutcomes struct {
	RENEW_CURRENT          ResumeConfirmationCommitOutcome
	RETURN_UNCHANGED_GRACE ResumeConfirmationCommitOutcome
	REJECT_RETIRED         ResumeConfirmationCommitOutcome
	REJECT_EXPIRED         ResumeConfirmationCommitOutcome
	REJECT_REVOKED         ResumeConfirmationCommitOutcome
}

// RESUME_CONFIRMATION_COMMIT_OUTCOME mirrors the TS constant object.
var RESUME_CONFIRMATION_COMMIT_OUTCOME = ResumeConfirmationCommitOutcomes{
	RENEW_CURRENT:          ResumeConfirmationRenewCurrent,
	RETURN_UNCHANGED_GRACE: ResumeConfirmationReturnUnchangedGrace,
	REJECT_RETIRED:         ResumeConfirmationRejectRetired,
	REJECT_EXPIRED:         ResumeConfirmationRejectExpired,
	REJECT_REVOKED:         ResumeConfirmationRejectRevoked,
}
