package groth16

import (
	"encoding/hex"
	"testing"

	"github.com/datachainlab/go-risc0-verifier/risc0"
)

func TestVerifyIntegrityV11(t *testing.T) {
	claimDigest_, err := hex.DecodeString("9cbe0c90f193cb5e5716c6bc1a780f164ca05254b8bd50485109d9d29544ea33")
	if err != nil {
		t.Fatal(err)
	}
	sealAndSelector, err := hex.DecodeString("50bd1769188540e643a5e4b1548e4c9391b0359afc1488d25fbfe41395e8847079f64d55148c07b36f0d2d44bfbdcdbe9fc79b48062a75dec02bbd5bfd5e3e530f8fa1520a5f1d99b7cf0bd29b0dbdb4fa65186559593e2c415f1e8ce27ab302cacc917a1db4a97e49f4d82194363c3af262c3b0bcf57fe846130012d081cc8c1fc0337d0de1958f4e4c5755815559104d7576a3bfc0f5fffdb630eace4cc76a5f3b617210692dedcde61b1e581a1700476ae51fa573e0adc0405dcef88e6b902f1364be01080d0fbc1429093d77b320405ff81037e7d1ba6e029baa155b71283e10cbee1e6f5375ed061c83c8ce7e3123774ce8debfd9e90e34c95429eda72d688594b1")
	if err != nil {
		t.Fatal(err)
	}
	var claimDigest [32]byte
	copy(claimDigest[:], claimDigest_)
	p, ok := GetVerifierParameters2(sealAndSelector[:4])
	if !ok {
		t.Fatal("GetVerifierParameters2 failed")
	}
	err = verifyIntegrity(p, sealAndSelector[4:], claimDigest)
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerifyIntegrityV13(t *testing.T) {
	journal, err := hex.DecodeString("0000000300000000050000001100906ed50000a1acc73eb45794fa1734f14d882e91925b6006f79d3bb2460df9d01b333d700900000000679f4f740000000067c6d52915150b07ff800e00000000000000000000000000000000000000000000000000000000000000000000000000000000000500000000000000070000000000000026ae825ffce1cf9dcdf682614f4d36704e7bca087bbb5264aca9301d7824cec8000000000000000000000000000000000000000000000000000000000000000083d719e77deaca1470f6baf62a4d774303c899db69020f9c70ee1dfc08c7ce9e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ce62d98178a799a876bcb77021ee98d13071c4ab000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000e494e54454c2d53412d3030333334000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e494e54454c2d53412d3030363135000000000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	imageIdBz, err := hex.DecodeString("a8980764a673186b94ec3bd1cc90dc6553b1117014cc387905edc01e53ba0c97")
	if err != nil {
		t.Fatal(err)
	}
	var imageId [32]byte
	copy(imageId[:], imageIdBz)
	claimDigest := risc0.CalculateClaimDigest(imageId, sha256(journal))
	sealAndSelector, err := hex.DecodeString("922fe23d2cbcd0f7dd6e2dcd125454a25bc7451e3fcfe69bc74c620afbf090685d2445d31e7cd0ea42b87264e8b3d633dcde9df5f4c5c345b07d05b08d6d9ac9e69bdc622a6872889033a687c6090a1ba689b72aac803ea644bb3119f51919339911a8f22d4e15f27a4af490d6fd2bde7b9b9b3d13ec4b547297503b20e4cac86f1f72c60d997cd0d1a79e290c1149321ac16e64b5e0889d9cdd0563329021d0816f17a82a4c50ca405fc8f4e8deeae7f5cc029823c9d7b454e2a55341e5285907c13b661e747895f55dfb2205c72fb08d1a6744a7c15291214d3c7f960ff0e4be9d311f07ddd9562c157139146fe9badd109a48ce3f1cfa0822187f4d384b99471ebe91")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := GetVerifierParameters2(sealAndSelector[:4])
	if !ok {
		t.Fatal("GetVerifierParameters2 failed")
	}
	err = verifyIntegrity(p, sealAndSelector[4:], claimDigest)
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerifyIntegrityV30(t *testing.T) {
	r := testReceiptV30.decode(t)
	p, ok := GetVerifierParameters(r.selector)
	if !ok {
		t.Fatal("GetVerifierParameters failed")
	}
	if err := verifyIntegrity(p, r.seal, r.claimDigest); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRISC0SealBySelectorV31(t *testing.T) {
	r := testReceiptV31.decode(t)
	if err := VerifyRISC0SealBySelector(r.selector, r.seal, r.imageID, r.journalDigest); err != nil {
		t.Fatal(err)
	}
	// The receipt does not prove another journal.
	journalDigest := r.journalDigest
	journalDigest[0] ^= 1
	if err := VerifyRISC0SealBySelector(r.selector, r.seal, r.imageID, journalDigest); err == nil {
		t.Fatal("verified a receipt for another journal")
	}
}

// A receipt verifies only with the parameters of its release, as the verifying keys and control
// roots of 3.0 and 3.1 differ.
func TestVerifyIntegrityAcrossVersions(t *testing.T) {
	v30, _ := risc0.FindVerifierParameters("3.0")
	v31, _ := risc0.FindVerifierParameters("3.1")
	r30 := testReceiptV30.decode(t)
	r31 := testReceiptV31.decode(t)
	if err := verifyIntegrity(v30, r30.seal, r30.claimDigest); err != nil {
		t.Fatal(err)
	}
	if err := verifyIntegrity(v31, r31.seal, r31.claimDigest); err != nil {
		t.Fatal(err)
	}
	if err := verifyIntegrity(v31, r30.seal, r30.claimDigest); err == nil {
		t.Fatal("3.1 verified a 3.0 receipt")
	}
	if err := verifyIntegrity(v30, r31.seal, r31.claimDigest); err == nil {
		t.Fatal("3.0 verified a 3.1 receipt")
	}
}

func TestVerifyIntegrityWithoutVerifyingKey(t *testing.T) {
	// Parameters built without a verifying key, as before verifying keys were part of them.
	v31, _ := risc0.FindVerifierParameters("3.1")
	params := risc0.VerifierParameters{ControlRoot: v31.ControlRoot, BN254ControlID: v31.BN254ControlID}
	// The zero verifying key consists of points at infinity, with which the pairing check would
	// accept the all-zero seal for any claim.
	if err := verifyIntegrity(params, make([]byte, 256), [32]byte{}); err == nil {
		t.Fatal("verified with the zero verifying key")
	}
}

type testReceipt struct {
	sealAndSelector string
	imageID         string
	journal         string
}

type decodedTestReceipt struct {
	selector      [4]byte
	seal          []byte
	imageID       [32]byte
	journalDigest [32]byte
	claimDigest   [32]byte
}

func (r testReceipt) decode(t *testing.T) decodedTestReceipt {
	t.Helper()
	sealAndSelector, err := hex.DecodeString(r.sealAndSelector)
	if err != nil {
		t.Fatal(err)
	}
	imageID, err := hex.DecodeString(r.imageID)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := hex.DecodeString(r.journal)
	if err != nil {
		t.Fatal(err)
	}
	var d decodedTestReceipt
	copy(d.selector[:], sealAndSelector[:4])
	d.seal = sealAndSelector[4:]
	copy(d.imageID[:], imageID)
	d.journalDigest = sha256(journal)
	d.claimDigest = risc0.CalculateClaimDigest(d.imageID, d.journalDigest)
	return d
}

// A receipt of RISC Zero 3.0.
var testReceiptV30 = testReceipt{
	sealAndSelector: "73c457ba2708b796ffbe2beafb20f3c313f4e8c05f8b2c1d5320a10e0e40a38f44584b9d2f1f2b0dc953ab24d707b5664bf4a4ab4b7c13ce7303f46af3ce10021fbbe3950df800fe0b015d9ece18c61a1095dbf9b9043a4fd5d7ab0593532e727c9d48a80d0bc9a26dcc2e2426bfa7747dda3a64a563d14596d9ef81b3807b958492ba13164020246d455ce5c7864b7e98af1c19c593b3e4b1723384f17a9e272e52d9cf0ef7eea2b3f3ad8622099b96b2950c304c3acb826daf42456a6e858a8c56ae7c1b295ab9e1b12107427031951322955ba7a30c613797a82ae9ffdcef77d06d4924ba37eeb963abb404775a498a34bc2d2f9222482a9e69124858e69d6ee8ccdc",
	imageID:         "27a8d21b54ce10b06901dca7de504f7421cfcad47bae69e8783e449519d99635",
	journal:         "0000000300000000050000000100606a000000d61f4e3d30011899d16131d4c940ef1f75ec53d7f9a70cbb3aab1f5ab0235b2b0000000068aea64900000000e8aea6484820f3376ae6b2f2034d3b7a4b48a778000000000000000000000000000000000000000000000000000000000000000005000000000000000700000000000000568b2634f9e30ab3df84ccc8a1fab58d87dcd02e02cbb62172ed4734215f0f38000000000000000000000000000000000000000000000000000000000000000083d719e77deaca1470f6baf62a4d774303c899db69020f9c70ee1dfc08c7ce9e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011770f0a82157d84d369a1935277fb8cca8b34e18000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000e494e54454c2d53412d3030333334000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e494e54454c2d53412d3030363135000000000000000000000000000000000000",
}

// The test receipt of RISC Zero 3.1.
// https://github.com/risc0/risc0-ethereum/blob/v3.1.0/contracts/test/TestReceiptV3_1.sol
var testReceiptV31 = testReceipt{
	sealAndSelector: "e71e662021a0c81a5cc1c5cddabc3eefe6a3841315ad1a1cd74da3f34db1db91d01240a70b220d069e774da52f06c0d0ca166b219f0e1b0548a08270fa88f5e71a55bb2911fba8d9c52968295894f9b6e1804afcda16b66956ad973a290cb8d6736813502b336b4ec0382ab1a7508781f3e1a8d7ea73d4491382cae39ec9f14aff07f53623bc5d3d6a718a686588bd6027b1713110031c85fa34117a4fed94d98a41fe8e0bcf572d3389eedcc34ec00bd1aa571b0bcaa80af13b30bf3cb26741e56deabb23d1abf7efdfba3f55523687ce10ef220c8d6d879f2e9161684f044e6e3597a2087d050b687d2242476dde08f789d726635f51ccd6fc216091297f0b7b416a6a",
	imageID:         "c92414d80cdeb43ba0f4ff4882447c21f18b547d41ffa506a84da164e8e31f7d",
	journal:         "6a75737420612073696d706c652072656365697074",
}
