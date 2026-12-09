package main

// Port of cloud/apps/push/src/delivery/durable-push-store.test.ts.

import (
	"context"
	"strings"
	"testing"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

func newDurableFixture(t *testing.T) (context.Context, *DurablePushStore, func() int64, func(int64), func()) {
	t.Helper()
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	now := int64(1_000_000)
	clock := func() int64 { return now }
	store := NewDurablePushStore(database, clock, nil)
	return ctx, store, clock, func(delta int64) { now += delta }, func() { _ = database.Close() }
}

func durableNotification(seq int64, kind string) *contract.PushNotification {
	notificationID := "notification-" + itoa(int(seq))
	state := contract.PushAgentStateFinished
	notification := &contract.PushNotification{
		NotificationID:    &notificationID,
		NotificationEpoch: "epoch",
		NotificationSeq:   seq,
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        &state,
		Title:             "Done",
		Body:              "",
	}
	if kind != "" {
		parsed := contract.PushKind(kind)
		notification.Kind = &parsed
	}
	return notification
}

func TestDurableAcceptanceQueuesOneDeliveryPerEventAndRecoversWork(t *testing.T) {
	ctx, store, clock, advance, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	database := store.database
	if _, err := store.Accept(ctx, "host", "phone", durableNotification(1, "")); err != nil {
		t.Fatalf("accept: %v", err)
	}
	restarted := NewDurablePushStore(database, clock, nil)
	if _, err := restarted.Accept(ctx, "host", "phone", durableNotification(1, "")); err != nil {
		t.Fatalf("accept restart: %v", err)
	}
	advance(1)
	if _, err := restarted.Accept(ctx, "host", "phone", durableNotification(2, "")); err != nil {
		t.Fatalf("accept second: %v", err)
	}
	delivery, err := restarted.Claim(ctx, nil)
	if err != nil || delivery == nil {
		t.Fatalf("claim: %v %v", delivery, err)
	}
	if delivery.Notification.NotificationSeq != 1 {
		t.Fatalf("seq = %d", delivery.Notification.NotificationSeq)
	}
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("second claim = %v %v", other, err)
	}
	advance(DeliveryLeaseMs)
	reclaimed, err := store.Claim(ctx, nil)
	if err != nil || reclaimed == nil {
		t.Fatalf("reclaim: %v %v", reclaimed, err)
	}
	if reclaimed.ID != delivery.ID || reclaimed.Lease == delivery.Lease {
		t.Fatalf("reclaimed = %+v delivery = %+v", reclaimed, delivery)
	}
	if err := restarted.Finish(ctx, delivery, nil); err != nil {
		t.Fatalf("finish stale: %v", err)
	}
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim after stale finish = %v %v", other, err)
	}
	if err := store.Finish(ctx, reclaimed, nil); err != nil {
		t.Fatalf("finish: %v", err)
	}
	second, err := restarted.Claim(ctx, nil)
	if err != nil || second == nil || second.Notification.NotificationSeq != 2 {
		t.Fatalf("second = %+v %v", second, err)
	}
	if err := restarted.Finish(ctx, second, nil); err != nil {
		t.Fatalf("finish second: %v", err)
	}
	if last, err := restarted.Claim(ctx, nil); err != nil || last != nil {
		t.Fatalf("final claim = %v %v", last, err)
	}
}

func TestDurableNeverExtendsExpiryAndRefusesConflictingDuplicate(t *testing.T) {
	ctx, store, _, advance, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	if _, err := store.Accept(ctx, "host", "phone", durableNotification(1, "")); err != nil {
		t.Fatalf("accept: %v", err)
	}
	changed := durableNotification(1, "")
	changed.Body = "changed"
	status, err := store.Accept(ctx, "host", "phone", changed)
	if err != nil || status != "error" {
		t.Fatalf("duplicate = %q %v", status, err)
	}
	delivery, err := store.Claim(ctx, nil)
	if err != nil || delivery == nil {
		t.Fatalf("claim: %v %v", delivery, err)
	}
	tenMinutes := int64(10 * 60_000)
	if err := store.Finish(ctx, delivery, &tenMinutes); err != nil {
		t.Fatalf("finish: %v", err)
	}
	advance(60_000)
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim = %v %v", other, err)
	}
	advance(5 * 60_000)
	if status, err := store.Accept(ctx, "host", "phone", durableNotification(1, "")); err != nil || status != "error" {
		t.Fatalf("replay = %q %v", status, err)
	}
}

func TestDurableOrdersDueRetryBeforeFreshAttemptWithoutDelay(t *testing.T) {
	ctx, store, _, advance, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	if _, err := store.Accept(ctx, "host", "phone", durableNotification(1, "")); err != nil {
		t.Fatalf("accept: %v", err)
	}
	first, err := store.Claim(ctx, nil)
	if err != nil || first == nil {
		t.Fatalf("claim: %v %v", first, err)
	}
	oneSecond := int64(1000)
	if err := store.Finish(ctx, first, &oneSecond); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim early = %v %v", other, err)
	}
	advance(1000)
	if _, err := store.Accept(ctx, "host", "phone", durableNotification(2, "")); err != nil {
		t.Fatalf("accept second: %v", err)
	}
	retry, err := store.Claim(ctx, nil)
	if err != nil || retry == nil || retry.Notification.NotificationSeq != 1 {
		t.Fatalf("retry = %+v %v", retry, err)
	}
	if err := store.Finish(ctx, retry, nil); err != nil {
		t.Fatalf("finish retry: %v", err)
	}
	fresh, err := store.Claim(ctx, nil)
	if err != nil || fresh == nil || fresh.Notification.NotificationSeq != 2 {
		t.Fatalf("fresh = %+v %v", fresh, err)
	}
	if err := store.Finish(ctx, fresh, nil); err != nil {
		t.Fatalf("finish fresh: %v", err)
	}
}

func TestDurableRollsQuotaAndPayloadBackTogetherOnPersistenceFailure(t *testing.T) {
	ctx, store, _, _, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	database := store.database
	if _, err := database.Query(ctx, "ALTER TABLE push_delivery_batches RENAME TO push_delivery_batches_unavailable"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	defer func() {
		_, _ = database.Query(ctx, "ALTER TABLE push_delivery_batches_unavailable RENAME TO push_delivery_batches")
	}()
	if _, err := store.Accept(ctx, "host", "phone", durableNotification(1, "")); err == nil ||
		!strings.Contains(err.Error(), "push_delivery_batches") {
		t.Fatalf("accept error = %v", err)
	}
	events, err := database.Query(ctx, "SELECT * FROM push_events")
	if err != nil || len(events) != 0 {
		t.Fatalf("events = %v %v", events, err)
	}
	recipients, err := database.Query(ctx, "SELECT * FROM push_event_recipients")
	if err != nil || len(recipients) != 0 {
		t.Fatalf("recipients = %v %v", recipients, err)
	}
}

func TestDurableSerializesConcurrentInstancesAtQuotaBoundary(t *testing.T) {
	ctx, store, clock, _, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	for seq := int64(0); seq < 299; seq++ {
		if _, err := store.Accept(ctx, "host", "phone", durableNotification(seq, "")); err != nil {
			t.Fatalf("accept %d: %v", seq, err)
		}
	}
	second := NewDurablePushStore(store.database, clock, nil)
	results := make(chan string, 6)
	for index := int64(0); index < 6; index++ {
		target := store
		if index%2 == 1 {
			target = second
		}
		go func(seq int64, target *DurablePushStore) {
			status, _ := target.Accept(ctx, "host", "phone", durableNotification(400+seq, ""))
			results <- status
		}(index, target)
	}
	queued, limited := 0, 0
	for range 6 {
		switch <-results {
		case "queued":
			queued++
		case "rate_limited":
			limited++
		}
	}
	if queued != 1 || limited != 5 {
		t.Fatalf("queued = %d limited = %d", queued, limited)
	}
}

func TestDurableCancelsUnsentAlertsAndPreventsOlderReplayAfterDismissal(t *testing.T) {
	ctx, store, _, _, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	alert := durableNotification(1, "")
	alertID := *alert.NotificationID
	alertSeq := int64(2)
	alertEpoch := alert.NotificationEpoch
	dismissal := &contract.PushNotification{
		NotificationID:    &alertID,
		NotificationEpoch: alertEpoch,
		NotificationSeq:   alertSeq,
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        alert.AgentState,
		Title:             "Done",
		Body:              "",
	}
	kind := contract.PushKindDismiss
	dismissal.Kind = &kind
	if _, err := store.Accept(ctx, "host", "phone", alert); err != nil {
		t.Fatalf("accept alert: %v", err)
	}
	if _, err := store.Accept(ctx, "host", "phone", dismissal); err != nil {
		t.Fatalf("accept dismissal: %v", err)
	}
	delivery, err := store.Claim(ctx, nil)
	if err != nil || delivery == nil || delivery.Notification.Kind == nil || *delivery.Notification.Kind != contract.PushKindDismiss {
		t.Fatalf("delivery = %+v %v", delivery, err)
	}
	if err := store.Finish(ctx, delivery, nil); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim = %v %v", other, err)
	}
	if _, err := store.Accept(ctx, "host", "another-phone", alert); err != nil {
		t.Fatalf("accept another: %v", err)
	}
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim another = %v %v", other, err)
	}
}

func TestDurableDoesNotResurrectInFlightAlertAfterDismissalAndFailure(t *testing.T) {
	ctx, store, _, advance, closeDatabase := newDurableFixture(t)
	defer closeDatabase()
	alert := durableNotification(1, "")
	alertID := *alert.NotificationID
	dismissal := &contract.PushNotification{
		NotificationID:    &alertID,
		NotificationEpoch: alert.NotificationEpoch,
		NotificationSeq:   2,
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        alert.AgentState,
		Title:             "Done",
		Body:              "",
	}
	kind := contract.PushKindDismiss
	dismissal.Kind = &kind
	if _, err := store.Accept(ctx, "host", "phone", alert); err != nil {
		t.Fatalf("accept alert: %v", err)
	}
	inFlight, err := store.Claim(ctx, nil)
	if err != nil || inFlight == nil {
		t.Fatalf("claim: %v %v", inFlight, err)
	}
	if _, err := store.Accept(ctx, "host", "phone", dismissal); err != nil {
		t.Fatalf("accept dismissal: %v", err)
	}
	oneSecond := int64(1000)
	if err := store.Finish(ctx, inFlight, &oneSecond); err != nil {
		t.Fatalf("finish in flight: %v", err)
	}
	dismissalDelivery, err := store.Claim(ctx, nil)
	if err != nil || dismissalDelivery == nil || dismissalDelivery.Notification.Kind == nil ||
		*dismissalDelivery.Notification.Kind != contract.PushKindDismiss {
		t.Fatalf("dismissal delivery = %+v %v", dismissalDelivery, err)
	}
	if err := store.Finish(ctx, dismissalDelivery, nil); err != nil {
		t.Fatalf("finish dismissal: %v", err)
	}
	advance(1000)
	if other, err := store.Claim(ctx, nil); err != nil || other != nil {
		t.Fatalf("claim = %v %v", other, err)
	}
	pending, err := store.PendingCount(ctx, "phone")
	if err != nil || pending != 0 {
		t.Fatalf("pending = %d %v", pending, err)
	}
}
