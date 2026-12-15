package protocol

import (
	"encoding/json"
	"testing"
)

func TestDeviceApprovalWireNames(t *testing.T) {
	// These strings are the contract with claimward-vpn-server.
	for got, want := range map[string]string{
		HeaderDeviceProof:        "Claimward-Device-Proof",
		HeaderDeviceNonce:        "Claimward-Device-Nonce",
		DeviceProofType:          "claimward-device-proof+jwt",
		DeviceProofAlg:           "ES256",
		ErrUseDeviceNonce:        "use_device_nonce",
		ErrDeviceProofRequired:   "device_proof_required",
		ErrInvalidDeviceProof:    "invalid_device_proof",
		ErrDeviceNotApproved:     "device_not_approved",
		ErrDeviceRevoked:         "device_revoked",
		ErrDeviceNotForIdentity:  "device_not_for_identity",
		ErrDeviceProtMismatch:    "device_protection_mismatch",
		ErrTooManyPending:        "too_many_pending",
		ErrTooManyDevices:        "too_many_devices",
		ErrDeviceListUnavailable: "device_list_unavailable",
		ProtectionSecureEnclave:  "secure-enclave",
		ProtectionTPM:            "tpm",
		ProtectionSoftware:       "software",
		DeviceApprovalRequired:   "required",
		DeviceApprovalReport:     "report",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if DeviceProofMaxBytes != 2048 {
		t.Errorf("DeviceProofMaxBytes = %d", DeviceProofMaxBytes)
	}
}

func TestDeviceApprovalDiscoveryMember(t *testing.T) {
	var cfg Configuration
	doc := `{"version":2,"providers":[],"exclusive":false,"device_approval":{"mode":"required","alg":["ES256"]}}`
	if err := json.Unmarshal([]byte(doc), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.DeviceApproval.AsksForProof() {
		t.Fatalf("%+v", cfg.DeviceApproval)
	}
	// Absent: omitted on the wire, and nothing is asked.
	b, _ := json.Marshal(Configuration{Version: ConfigurationVersion})
	var top map[string]any
	_ = json.Unmarshal(b, &top)
	if _, ok := top["device_approval"]; ok {
		t.Errorf("device_approval present in %s", b)
	}
}

func TestAsksForProof(t *testing.T) {
	for name, tc := range map[string]struct {
		d    *DeviceApproval
		want bool
	}{
		"nil":           {nil, false},
		"required":      {&DeviceApproval{Mode: "required", Alg: []string{"ES256"}}, true},
		"also others":   {&DeviceApproval{Mode: "required", Alg: []string{"EdDSA", "ES256"}}, true},
		"no alg":        {&DeviceApproval{Mode: "required"}, false},
		"other alg":     {&DeviceApproval{Mode: "required", Alg: []string{"RS256"}}, false},
		"report":        {&DeviceApproval{Mode: "report", Alg: []string{"ES256"}}, true},
		"report no alg": {&DeviceApproval{Mode: "report"}, false},
		"off":           {&DeviceApproval{Mode: "off", Alg: []string{"ES256"}}, false},
		"empty mode":    {&DeviceApproval{Alg: []string{"ES256"}}, false},
		"case variant":  {&DeviceApproval{Mode: "Required", Alg: []string{"ES256"}}, false},
	} {
		if got := tc.d.AsksForProof(); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
