package main

// Port of cloud/apps/push/src/delivery/push-badge-send.ts.

import (
	"context"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// BadgeSendDeps bundles the badge-send collaborators.
type BadgeSendDeps struct {
	Devices       *PushDeviceRegistryStore
	Badges        *PushBadgeCountStore
	DeliveryStore *DurablePushStore
	Dispatcher    *PushDispatcher
	Now           func() int64
}

// SendBadge sends now, not queued: the total is read at send time, so the
// host's next update is the retry.
func SendBadge(ctx context.Context, deps BadgeSendDeps, registrationID, hostFingerprint string, notification *contract.PushNotification) contract.PushSendStatus {
	outcome := deps.Dispatcher.SendOnce(ctx, BuildPushDelivery(struct {
		ExpiresAt       int64
		RegistrationID  string
		HostFingerprint string
		Notification    *contract.PushNotification
	}{
		ExpiresAt:       deps.Now() + contract.PUSH_LIMITS.NotificationTTLSeconds*1000,
		RegistrationID:  registrationID,
		HostFingerprint: hostFingerprint,
		Notification:    notification,
	}))
	if outcome.Status == "sent" {
		return contract.PushSendStatusQueued
	}
	return contract.PushSendStatus(outcome.Status)
}

// SendHostBadge records the host's count for each of its registrations and
// pushes each phone its new total.
func SendHostBadge(
	ctx context.Context,
	deps BadgeSendDeps,
	hostFingerprint string,
	registrationIDs []string,
	notification *contract.PushNotification,
	badge int64,
) ([]contract.PushSendResult, error) {
	owned, err := deps.Devices.FindOwned(ctx, hostFingerprint, registrationIDs)
	if err != nil {
		return nil, err
	}
	live := false
	for _, device := range owned {
		if !device.Dead {
			live = true
			break
		}
	}
	admitted := false
	if live {
		admitted, err = deps.DeliveryStore.AdmitBadge(ctx, hostFingerprint)
		if err != nil {
			return nil, err
		}
	}
	results := make([]contract.PushSendResult, 0, len(registrationIDs))
	for _, registrationID := range registrationIDs {
		device, present := owned[registrationID]
		if !present || device.Dead {
			status := contract.PushSendStatusError
			if present {
				status = contract.PushSendStatusDead
			}
			results = append(results, contract.PushSendResult{RegistrationID: registrationID, Status: status})
			continue
		}
		// Recorded even when throttled: the phone's next alert carries the total.
		if err := deps.Badges.Record(ctx, registrationID, badge); err != nil {
			return nil, err
		}
		if !admitted {
			results = append(results, contract.PushSendResult{
				RegistrationID: registrationID,
				Status:         contract.PushSendStatusRateLimited,
			})
			continue
		}
		results = append(results, contract.PushSendResult{
			RegistrationID: registrationID,
			Status:         SendBadge(ctx, deps, registrationID, hostFingerprint, notification),
		})
	}
	return results, nil
}

// SendRemovalBadge sends the phone's new total after a removal.
func SendRemovalBadge(ctx context.Context, deps BadgeSendDeps, removed struct {
	RegistrationID string
	Token          string
}, share int64) error {
	if share == 0 {
		return nil
	}
	carrier, err := deps.Badges.Carrier(ctx, removed.Token)
	if err != nil {
		return err
	}
	if carrier == nil {
		return nil
	}
	kind := contract.PushKindBadge
	notification := &contract.PushNotification{
		Kind:              &kind,
		NotificationEpoch: "removed:" + removed.RegistrationID,
		NotificationSeq:   0,
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        nil,
		Title:             "Orca",
		Body:              "",
	}
	SendBadge(ctx, deps, carrier.RegistrationID, carrier.HostFingerprint, notification)
	return nil
}
