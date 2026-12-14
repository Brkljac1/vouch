package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/hash"
	"github.com/consensys/gnark-crypto/signature"
	"github.com/consensys/gnark-crypto/signature/eddsa"
)

func GenerateKeys() (signature.Signer, error) {
	privateKey, err := eddsa.New(tedwards.BN254, rand.Reader)
	if err != nil {
		return nil, err
	}
	return privateKey, nil
}

func SplitDigest(rawDigest string) (*big.Int, *big.Int, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(rawDigest), "sha256:")
	if len(clean) != 64 {
		return nil, nil, fmt.Errorf("invalid sha256 digest length: expected 64 hex chars, got %d", len(clean))
	}

	digestBytes, err := hex.DecodeString(clean)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid hex digest: %w", err)
	}

	hi := new(big.Int).SetBytes(digestBytes[:16]) 
	lo := new(big.Int).SetBytes(digestBytes[16:]) 
	return hi, lo, nil
}

func SignReport(privKey signature.Signer, digestHi, digestLo *big.Int, FreshnessTS uint64, vulns [4]uint64) ([]byte, error) {
	hFunc := hash.MIMC_BN254.New()

	var el fr.Element
	el.SetBigInt(digestHi)
	b := el.Bytes()
	hFunc.Write(b[:])

	el.SetBigInt(digestLo)
	b = el.Bytes()
	hFunc.Write(b[:])
	
	el.SetUint64(FreshnessTS)
	b = el.Bytes()
	hFunc.Write(b[:])
	
	for i := 0; i < 4; i++ {
		el.SetUint64(vulns[i])
		b = el.Bytes()
		hFunc.Write(b[:])
	}
	msg := hFunc.Sum(nil)

	hFunc.Reset()

	sig, err := privKey.Sign(msg, hFunc)
	if err != nil {
		return nil, err
	}
	return sig, nil
}