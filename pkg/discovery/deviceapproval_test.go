package discovery

import (
	"strings"
	"testing"
)

const gh = `"providers":[{"id":"gh","kind":"github","name":"GitHub","github_client_id":"Iv1.x"}]`

func TestDecodeDeviceApproval(t *testing.T) {
	cfg, err := Decode([]byte(`{"version":2,` + gh + `,"device_approval":{"mode":"required","alg":["ES256"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DeviceApproval.AsksForProof() {
		t.Errorf("%+v", cfg.DeviceApproval)
	}
	// Absent: nothing is asked, and an old server's document still decodes.
	cfg, err = Decode([]byte(doc))
	if err != nil || cfg.DeviceApproval != nil || cfg.DeviceApproval.AsksForProof() {
		t.Errorf("%+v %v", cfg.DeviceApproval, err)
	}
	// Report mode asks too: the roll-out collects the proofs.
	cfg, err = Decode([]byte(`{"version":2,` + gh + `,"device_approval":{"mode":"report","alg":["ES256"]}}`))
	if err != nil || !cfg.DeviceApproval.AsksForProof() {
		t.Errorf("report mode: %+v %v", cfg.DeviceApproval, err)
	}
	// An unknown mode decodes (a later server mode) and asks for nothing.
	cfg, err = Decode([]byte(`{"version":2,` + gh + `,"device_approval":{"mode":"later","alg":["ES256"]}}`))
	if err != nil || cfg.DeviceApproval.AsksForProof() {
		t.Errorf("unknown mode: %+v %v", cfg.DeviceApproval, err)
	}
}

func TestDecodeDeviceApprovalIsBounded(t *testing.T) {
	long := strings.Repeat("a", 33)
	for name, member := range map[string]string{
		"long mode":     `{"mode":"` + long + `","alg":["ES256"]}`,
		"long alg":      `{"mode":"required","alg":["` + long + `"]}`,
		"many algs":     `{"mode":"required","alg":["a","b","c","d","e","f","g","h","i"]}`,
		"not an object": `"required"`,
	} {
		if cfg, err := Decode([]byte(`{"version":2,` + gh + `,"device_approval":` + member + `}`)); err == nil {
			t.Errorf("%s: accepted %+v", name, cfg.DeviceApproval)
		}
	}
}
