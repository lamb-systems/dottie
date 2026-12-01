package service

import (
	"context"
	"errors"
)

var ErrPublicationReconciliation = errors.New("publication reconciliation refused")

type publicationReconciliationStage string
type publicationReconciliationReason string

type publicationReconciliationError struct {
	stage        publicationReconciliationStage
	reason       publicationReconciliationReason
	cancellation error
}

func (e *publicationReconciliationError) Error() string {
	return "publication reconciliation: " + string(e.stage) + "/" + string(e.reason)
}

func (e *publicationReconciliationError) Is(target error) bool {
	return target == ErrPublicationReconciliation || target != nil && target == e.cancellation
}

func (e *publicationReconciliationError) Stage() string  { return string(e.stage) }
func (e *publicationReconciliationError) Reason() string { return string(e.reason) }

const (
	publicationReasonRequestInvalid publicationReconciliationReason = "request_invalid"
	publicationReasonCanceled       publicationReconciliationReason = "canceled"
	publicationReasonNoFloor        publicationReconciliationReason = "no_floor"
	publicationReasonUnavailable    publicationReconciliationReason = "unavailable"
	publicationReasonBinding        publicationReconciliationReason = "binding_mismatch"
	publicationReasonFloor          publicationReconciliationReason = "floor_mismatch"
	publicationReasonEvidence       publicationReconciliationReason = "evidence_mismatch"
	publicationReasonRecord         publicationReconciliationReason = "record_invalid"
	publicationReasonPayload        publicationReconciliationReason = "payload_invalid"
	publicationReasonPosition       publicationReconciliationReason = "position_changed"
)

func publicationReconciliationFailure(
	ctx context.Context,
	stage publicationReconciliationStage,
	reason publicationReconciliationReason,
	cause error,
) error {
	cancellation := error(nil)
	if ctx != nil {
		if err := ctx.Err(); errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			cancellation = err
		}
	}
	if cancellation == nil {
		if errors.Is(cause, context.Canceled) {
			cancellation = context.Canceled
		} else if errors.Is(cause, context.DeadlineExceeded) {
			cancellation = context.DeadlineExceeded
		}
	}
	if cancellation != nil {
		reason = publicationReasonCanceled
	}
	return &publicationReconciliationError{stage: stage, reason: reason, cancellation: cancellation}
}
