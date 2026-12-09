package main

// Port of cloud/apps/push/src/delivery/push-dispatcher.ts.

import (
	"context"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// PushDispatcherOptions configures the dispatcher.
type PushDispatcherOptions struct {
	Devices   *PushDeviceRegistryStore
	Badges    *PushBadgeCountStore
	Apns      APNSSender
	Fcm       FCMSender
	OnOutcome func(status string)
}

// PushDispatcher retires a registration when the provider says the token is gone.
type PushDispatcher struct {
	options PushDispatcherOptions
}

// NewPushDispatcher builds a dispatcher.
func NewPushDispatcher(options PushDispatcherOptions) *PushDispatcher {
	return &PushDispatcher{options: options}
}

// SendOnce performs one provider send.
func (d *PushDispatcher) SendOnce(ctx context.Context, queued PushDelivery) PushProviderOutcome {
	device, err := d.options.Devices.FindByID(ctx, queued.RegistrationID)
	if err != nil {
		return PushProviderOutcome{Status: "error", Reason: "registration_lookup_failed", Retryable: true}
	}
	if device == nil || device.Dead {
		return deadOutcome("registration_unavailable")
	}
	// Android launchers count the notifications they show; there is no icon
	// number to set.
	if queued.Orca.Kind != nil && *queued.Orca.Kind == contract.PushKindBadge && device.Platform != contract.PushPlatformIOS {
		return sentOutcome()
	}
	delivery := queued
	if device.Platform == contract.PushPlatformIOS &&
		(queued.Orca.Kind == nil || *queued.Orca.Kind != contract.PushKindDismiss) {
		// Summed at send time, so a queued push never carries a total another
		// host has since moved.
		badge, present, err := d.options.Badges.Total(ctx, device.Token)
		if err != nil {
			return PushProviderOutcome{Status: "error", Reason: "badge_lookup_failed", Retryable: true}
		}
		if present {
			delivery.Badge = &badge
		}
	}
	var outcome PushProviderOutcome
	if device.Platform == contract.PushPlatformIOS {
		if d.options.Apns != nil {
			environment := contract.ApnsEnvironmentProduction
			if device.ApnsEnvironment != nil {
				environment = *device.ApnsEnvironment
			}
			outcome = d.options.Apns.Send(delivery, ApnsDevice{device.Token, environment})
		} else {
			outcome = errorOutcome("apns_not_configured")
		}
	} else {
		if d.options.Fcm != nil {
			outcome = d.options.Fcm.Send(ctx, delivery, FcmDevice{device.Token})
		} else {
			outcome = errorOutcome("fcm_not_configured")
		}
	}
	if d.options.OnOutcome != nil {
		d.options.OnOutcome(outcome.Status)
	}
	if outcome.Status == "dead" {
		_ = d.options.Devices.MarkDead(ctx, *device)
	}
	if outcome.Status != "sent" {
		warnEvent(map[string]any{
			"event":    "orca_push_delivery_failed",
			"platform": device.Platform,
			"status":   outcome.Status,
			"reason":   outcome.Reason,
			"host":     FingerprintLogPrefix(delivery.HostFingerprint),
		})
	}
	return outcome
}
