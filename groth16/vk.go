package groth16

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/datachainlab/go-risc0-verifier/risc0"
	"github.com/iden3/go-rapidsnark/verifier/bn256"
)

// VK is the Verification Key data structure in bn256 format.
type VK struct {
	Alpha *bn256.G1
	Beta  *bn256.G2
	Gamma *bn256.G2
	Delta *bn256.G2
	IC    []*bn256.G1
}

// decodeVerifyingKey decodes the verifying key into bn256 points.
//
// It refuses a point at infinity, as RISC Zero does. The zero value of risc0.Groth16VerifyingKey
// decodes to points at infinity only, and verifying with it would accept the all-zero seal.
func decodeVerifyingKey(raw risc0.Groth16VerifyingKey) (*VK, error) {
	vk := VK{
		Alpha: new(bn256.G1),
		Beta:  new(bn256.G2),
		Gamma: new(bn256.G2),
		Delta: new(bn256.G2),
		IC:    make([]*bn256.G1, len(raw.IC)),
	}
	if err := unmarshalG1(vk.Alpha, raw.Alpha); err != nil {
		return nil, fmt.Errorf("failed to unmarshal alpha: %w", err)
	}
	if err := unmarshalG2(vk.Beta, raw.Beta); err != nil {
		return nil, fmt.Errorf("failed to unmarshal beta: %w", err)
	}
	if err := unmarshalG2(vk.Gamma, raw.Gamma); err != nil {
		return nil, fmt.Errorf("failed to unmarshal gamma: %w", err)
	}
	if err := unmarshalG2(vk.Delta, raw.Delta); err != nil {
		return nil, fmt.Errorf("failed to unmarshal delta: %w", err)
	}
	for i, ic := range raw.IC {
		vk.IC[i] = new(bn256.G1)
		if err := unmarshalG1(vk.IC[i], ic); err != nil {
			return nil, fmt.Errorf("failed to unmarshal IC[%d]: %w", i, err)
		}
	}
	return &vk, nil
}

func unmarshalG1(p *bn256.G1, coords [2][32]byte) error {
	bz := concatBytes32(coords[:]...)
	if isZero(bz) {
		return errors.New("point at infinity")
	}
	_, err := p.Unmarshal(bz)
	return err
}

func unmarshalG2(p *bn256.G2, coords [4][32]byte) error {
	bz := concatBytes32(coords[:]...)
	if isZero(bz) {
		return errors.New("point at infinity")
	}
	_, err := p.Unmarshal(bz)
	return err
}

func isZero(bz []byte) bool {
	return bytes.Equal(bz, make([]byte, len(bz)))
}

// verifyingKeyDigest returns the digest of the verifying key, as RISC Zero's VerifyingKey::digest.
func verifyingKeyDigest(vk risc0.Groth16VerifyingKey) [32]byte {
	icDigests := make([][32]byte, len(vk.IC))
	for i, ic := range vk.IC {
		icDigests[i] = sha256(concatBytes32(ic[:]...))
	}

	var data []byte
	data = append(data, sha256Bytes([]byte("risc0_groth16.VerifyingKey"))...)
	data = append(data, sha256Items(vk.Alpha[:]...)...)
	data = append(data, sha256Items(vk.Beta[:]...)...)
	data = append(data, sha256Items(vk.Gamma[:]...)...)
	data = append(data, sha256Items(vk.Delta[:]...)...)
	data = append(data, taggedList(sha256([]byte("risc0_groth16.VerifyingKey.IC")), icDigests)...)
	data = append(data, []byte{0x05, 0x00}...)
	return sha256(data)
}
