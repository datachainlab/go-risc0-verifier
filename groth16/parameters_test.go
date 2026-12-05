package groth16

import (
	"encoding/hex"
	"testing"

	"github.com/datachainlab/go-risc0-verifier/risc0"
)

func TestVerifierParametersDigest(t *testing.T) {
	// The digests of the versions' parameters, as asserted by RISC Zero's
	// groth16_receipt_verifier_parameters_is_stable test (risc0/zkvm/src/receipt/groth16.rs),
	// which has the same value in every release of a version. The first 4 bytes of a digest are
	// the selector.
	cases := map[string]string{
		"1.0": "310fe598e8e3e92fa805bc272d7f587898bb8b68c4d5d7938db884abaa76e15c",
		"1.1": "50bd1769093e74abda3711c315d84d78e3e282173f6304a33272d92abb590ef5",
		"1.2": "c101b42bcacd62e35222b1207223250814d05dd41d41f8cadc1f16f86707ae15",
		"1.3": "922fe23df5e34fb682204d86f43f46ff2cf12ee1bb1ee897ae5862c9b3e3e784",
		"2.0": "9f39696cb3ae9d6038d6b7a55c09017f0cf35e226ad7582b82dbabb0dae53385",
		"2.1": "f536085a791bdbc6cb46ab3074f88e9e94eabb192de8daca3caee1f4ed811b08",
		"2.2": "bb001d444841d70e8bc0c7d034b349044bf3cf0117afb702b2f1e898b7dd13cc",
		"2.3": "bb001d444841d70e8bc0c7d034b349044bf3cf0117afb702b2f1e898b7dd13cc",
		"3.0": "73c457ba541936f0d907daf0c7253a39a9c5c427c225ba7709e44702d3c6eedc",
		"3.1": "e71e6620a834f4d8dc1998476b865a9a6437a14474f9442cf8664f9ec22a5eee",
	}
	allParams := risc0.GetVerifierParameters()
	if len(allParams) != len(cases) {
		t.Fatalf("expected %d versions, got %d", len(cases), len(allParams))
	}
	for version, expected := range cases {
		params, ok := allParams[version]
		if !ok {
			t.Fatalf("version %s not found", version)
		}
		digest := verifierParametersDigest(params)
		if actual := hex.EncodeToString(digest[:]); actual != expected {
			t.Errorf("version %s: expected digest: %s, actual: %s", version, expected, actual)
		}
		selector := CalculateSelector(params)
		if actual := hex.EncodeToString(selector[:]); actual != expected[:8] {
			t.Errorf("version %s: expected selector: %s, actual: %s", version, expected[:8], actual)
		}
		if p, ok := GetVerifierParameters(selector); !ok || p != params {
			t.Errorf("version %s: GetVerifierParameters(%x) does not return its parameters", version, selector)
		}
	}
}
