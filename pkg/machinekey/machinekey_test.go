package machinekey_test

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/machinekey"
	"github.com/claimward/claimward-vpn-client/pkg/machinekey/machinekeytest"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

func TestDescribe(t *testing.T) {
	k := machinekeytest.New(t)
	info, err := machinekey.Describe(k)
	if err != nil {
		t.Fatal(err)
	}
	pt, _ := k.Public()
	fp, _ := deviceproof.FingerprintHex(pt)
	short, _ := deviceproof.ShortFingerprint(pt)
	if info.Fingerprint != fp || info.Short != short || info.Protection != protocol.ProtectionSoftware {
		t.Errorf("%+v", info)
	}
}

func TestDescribeRefusesAnUnknownProtection(t *testing.T) {
	k := machinekeytest.New(t)
	k.Prot = "magic"
	if _, err := machinekey.Describe(k); err == nil {
		t.Fatal("accepted an unknown protection class")
	}
}

// pubKey is a Key whose public point is whatever the test says.
type pubKey struct {
	*machinekeytest.Key
	point []byte
	err   error
}

func (p pubKey) Public() ([]byte, error) { return p.point, p.err }

func TestDescribeNamesItsRefusals(t *testing.T) {
	boom := errors.New("boom")
	k := machinekeytest.New(t)
	if _, err := machinekey.Describe(pubKey{Key: k, err: boom}); !errors.Is(err, boom) {
		t.Errorf("public key failure: %v", err)
	}
	off := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	_, err := machinekey.Describe(pubKey{Key: k, point: off})
	if err == nil || !strings.Contains(err.Error(), "not on the P-256 curve") {
		t.Errorf("off-curve point: %v", err)
	}
	k.Prot = "magic"
	_, err = machinekey.Describe(k)
	if err == nil || !strings.Contains(err.Error(), "unknown protection") {
		t.Errorf("protection: %v", err)
	}
}

func TestSignHookReplacesTheSignature(t *testing.T) {
	k := machinekeytest.New(t)
	want := []byte{9, 9}
	k.SignHook = func([]byte) ([]byte, error) { return want, nil }
	got, err := k.Sign([]byte("m"))
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("SignHook ignored: %v %v", got, err)
	}
}

func TestAProofFromAMachineKeyVerifies(t *testing.T) {
	k := machinekeytest.New(t)
	now := time.Now()
	c := deviceproof.Claims{
		HTM: "POST", HTU: "https://vpn.example.org/api/v1/enroll", IAT: now.Unix(), Nonce: "n",
		WG: "wg=", ATH: deviceproof.Ath("tok"), Prot: k.Protection(),
	}
	p, err := deviceproof.Build(k, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deviceproof.Verify(p, deviceproof.Expect{Method: "POST", URL: c.HTU, WG: "wg=", Bearer: "tok", Now: now}); err != nil {
		t.Fatal(err)
	}
}

// TestNoProductionImportOfMachinekeytest: a software key is copyable, so no
// non-test file of the module may import it. It is the gate that keeps the
// software backend out of every production binary.
func TestNoProductionImportOfMachinekeytest(t *testing.T) {
	root := filepath.Join("..", "..")
	const banned = "github.com/claimward/claimward-vpn-client/pkg/machinekey/machinekeytest"
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "testdata" {
				return fs.SkipDir
			}
			// The package itself may be anything: it is the thing being kept out.
			if filepath.Base(path) == "machinekeytest" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		scanned++
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == banned {
				t.Errorf("%s imports the software test key", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 20 {
		t.Fatalf("scanned only %d files: the walk did not reach the module", scanned)
	}
}
