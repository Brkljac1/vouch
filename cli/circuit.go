package main

import (
	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/rangecheck"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type Critical struct {
	ImageDigestHi frontend.Variable `gnark:",public"`
	ImageDigestLo frontend.Variable `gnark:",public"`
	MaxCritical   frontend.Variable `gnark:",public"`
	PublicKey     eddsa.PublicKey   `gnark:",public"`
	FreshnessTS   frontend.Variable `gnark:",public"`

	Vulnerabilities [4]frontend.Variable // [critical, high, medium, low]
	Signature       eddsa.Signature
}

func (circuit *Critical) Define(api frontend.API) error {
	curve, err := twistededwards.NewEdCurve(api, tedwards.BN254)
	if err != nil {
		return err
	}

	hFunc, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}

	hFunc.Write(circuit.ImageDigestHi)
	hFunc.Write(circuit.ImageDigestLo)
	hFunc.Write(circuit.FreshnessTS)
	for i := 0; i < 4; i++ {
		hFunc.Write(circuit.Vulnerabilities[i])
	}
	msg := hFunc.Sum()

	hFunc.Reset()

	rc := rangecheck.New(api)
	rc.Check(circuit.ImageDigestHi, 128)
	rc.Check(circuit.ImageDigestLo, 128)

	api.AssertIsLessOrEqual(circuit.Vulnerabilities[0], circuit.MaxCritical)
	return eddsa.Verify(curve, circuit.Signature, msg, circuit.PublicKey, &hFunc)
}