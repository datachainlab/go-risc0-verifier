package groth16

import (
	"fmt"

	"github.com/datachainlab/go-risc0-verifier/risc0"
)

var (
	// selector -> verifier parameters
	risc0SelectorVerifierParameters map[[4]byte]risc0.VerifierParameters
	// verifying key of the supported verifier parameters -> its decoded form
	decodedVerifyingKeys map[risc0.Groth16VerifyingKey]*VK
)

func init() {
	verifierParams := risc0.GetVerifierParameters()
	risc0SelectorVerifierParameters = make(map[[4]byte]risc0.VerifierParameters)
	decodedVerifyingKeys = make(map[risc0.Groth16VerifyingKey]*VK)
	for version, params := range verifierParams {
		selector := CalculateSelector(params)
		if other, ok := risc0SelectorVerifierParameters[selector]; ok && other != params {
			panic(fmt.Errorf("selector collision: %x (version %s)", selector, version))
		}
		risc0SelectorVerifierParameters[selector] = params

		if _, ok := decodedVerifyingKeys[params.VerifyingKey]; !ok {
			vk, err := decodeVerifyingKey(params.VerifyingKey)
			if err != nil {
				panic(fmt.Errorf("invalid verifying key (version %s): %w", version, err))
			}
			decodedVerifyingKeys[params.VerifyingKey] = vk
		}
	}
}

// CalculateSelector calculates the selector from the verifier parameters.
func CalculateSelector(params risc0.VerifierParameters) [4]byte {
	digest := verifierParametersDigest(params)
	var selector [4]byte
	copy(selector[:], digest[:4])
	return selector
}

// verifierParametersDigest returns the digest of the verifier parameters, as RISC Zero's
// Groth16ReceiptVerifierParameters::digest.
func verifierParametersDigest(params risc0.VerifierParameters) [32]byte {
	vkDigest := verifyingKeyDigest(params.VerifyingKey)
	var data [130]byte
	copy(data[:32], sha256Bytes([]byte("risc0.Groth16ReceiptVerifierParameters")))
	copy(data[32:64], params.ControlRoot[:])
	copy(data[64:96], params.BN254ControlID[:])
	copy(data[96:128], vkDigest[:])
	copy(data[128:], []byte{0x03, 0x00})
	return sha256(data[:])
}

// getVerifyingKey returns the decoded form of the verifying key of the verifier parameters.
func getVerifyingKey(params risc0.VerifierParameters) (*VK, error) {
	if vk, ok := decodedVerifyingKeys[params.VerifyingKey]; ok {
		return vk, nil
	}
	return decodeVerifyingKey(params.VerifyingKey)
}

// GetVerifierParameters returns the verifier parameters corresponding to the given selector.
func GetVerifierParameters(selector [4]byte) (risc0.VerifierParameters, bool) {
	params, ok := risc0SelectorVerifierParameters[selector]
	return params, ok
}

// GetVerifierParameters2 returns the verifier parameters corresponding to the given selector.
func GetVerifierParameters2(selector []byte) (risc0.VerifierParameters, bool) {
	var s [4]byte
	copy(s[:], selector)
	return GetVerifierParameters(s)
}
