package main

// Port of cloud/apps/push/src/delivery/push-queued-dismissal.ts.

import (
	"context"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// ReconcileQueuedDismissal records a dismissal and cancels unsent alerts.
func ReconcileQueuedDismissal(
	ctx context.Context,
	tx clouddatabase.CloudDatabase,
	host string,
	registrationID string,
	notification *contract.PushNotification,
	now int64,
) (bool, error) {
	if notification.NotificationID == nil {
		return false, nil
	}
	key := []any{host, notification.NotificationEpoch, *notification.NotificationID}
	dismissed, err := tx.Query(ctx,
		"SELECT notification_seq FROM push_dismissed_events WHERE host_fingerprint = ? AND notification_epoch = ? AND notification_id = ?",
		key...)
	if err != nil {
		return false, err
	}
	dismissedSeq := int64(-1)
	if len(dismissed) > 0 {
		dismissedSeq = intValue(dismissed[0]["notification_seq"])
	}
	if notification.EffectiveKind() != contract.PushKindDismiss {
		return dismissedSeq >= notification.NotificationSeq, nil
	}
	if _, err := tx.Query(ctx,
		`INSERT INTO push_dismissed_events(host_fingerprint, notification_epoch, notification_id, notification_seq, created_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(host_fingerprint, notification_epoch, notification_id)
		DO UPDATE SET notification_seq = CASE WHEN push_dismissed_events.notification_seq > excluded.notification_seq THEN push_dismissed_events.notification_seq ELSE excluded.notification_seq END, created_at = excluded.created_at`,
		append(key, notification.NotificationSeq, now)...); err != nil {
		return false, err
	}
	deliveries, err := tx.Query(ctx,
		"SELECT batch_id, payload_json FROM push_delivery_batches WHERE host_fingerprint = ? AND registration_id = ? AND kind = 'alert' AND state = 'pending' AND lease_until <= ?",
		host, registrationID, now)
	if err != nil {
		return false, err
	}
	for _, delivery := range deliveries {
		queued, err := ParsePushDeliveryPayload(stringValue(delivery["payload_json"]))
		if err != nil {
			return false, err
		}
		if queued.NotificationEpoch != notification.NotificationEpoch ||
			queued.NotificationID == nil || notification.NotificationID == nil ||
			*queued.NotificationID != *notification.NotificationID ||
			queued.NotificationSeq > notification.NotificationSeq {
			continue
		}
		// The lease guard re-evaluates after a concurrent claim commits; that
		// alert then goes out and this dismissal is delivered after it.
		if _, err := tx.Query(ctx,
			"DELETE FROM push_delivery_batches WHERE batch_id = ? AND state = 'pending' AND lease_until <= ?",
			delivery["batch_id"], now); err != nil {
			return false, err
		}
	}
	return false, nil
}

// IsDismissedAlert reports whether a newer dismissal has already been recorded.
func IsDismissedAlert(
	ctx context.Context,
	tx clouddatabase.CloudDatabase,
	host string,
	notification *contract.PushNotification,
) (bool, error) {
	if notification.EffectiveKind() == contract.PushKindDismiss || notification.NotificationID == nil {
		return false, nil
	}
	rows, err := tx.Query(ctx,
		"SELECT notification_seq FROM push_dismissed_events WHERE host_fingerprint = ? AND notification_epoch = ? AND notification_id = ?",
		host, notification.NotificationEpoch, *notification.NotificationID)
	if err != nil {
		return false, err
	}
	sequence := int64(-1)
	if len(rows) > 0 {
		sequence = intValue(rows[0]["notification_seq"])
	}
	return sequence >= notification.NotificationSeq, nil
}
