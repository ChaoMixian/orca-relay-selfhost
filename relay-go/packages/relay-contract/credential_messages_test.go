package relaycontract

import (
	"encoding/json"
	"testing"
)

func TestOutboundCredentialMessagesMarshalCamelCase(t *testing.T) {
	grace := int64(7)
	installed, _ := json.Marshal(DeviceCredentialInstalled{V: 1, ReqID: "r", AuthorizationMode: "authenticated-direct", CurrentVersion: 2, ResumeExpiresAt: 9, GraceExpiresAt: &grace})
	if got := string(installed); got != `{"v":1,"reqId":"r","authorizationMode":"authenticated-direct","currentVersion":2,"resumeExpiresAt":9,"graceExpiresAt":7}` {
		t.Fatalf("installed = %s", got)
	}
	confirmed, _ := json.Marshal(DeviceResumeConfirmed{V: 1, ReqID: "r", CurrentVersion: 2, AcceptedAs: "current", Renewed: true, ResumeExpiresAt: 9})
	if got := string(confirmed); got != `{"v":1,"reqId":"r","currentVersion":2,"acceptedAs":"current","renewed":true,"resumeExpiresAt":9}` {
		t.Fatalf("confirmed = %s", got)
	}
}
