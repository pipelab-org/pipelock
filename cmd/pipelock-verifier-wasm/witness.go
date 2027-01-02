// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
)

// verifyReceiptWitness takes ordered named files, a receipt key, witness bytes,
// an array of witness pins, and an optional directory-mode boolean.
func verifyReceiptWitness(_ js.Value, args []js.Value) (reply any) {
	defer func() {
		if failure := recover(); failure != nil {
			reply = witnessError(2, fmt.Errorf("verify receipt witness: %v", failure))
		}
	}()
	if len(args) < 4 || len(args) > 5 || args[1].Type() != js.TypeString ||
		!js.Global().Get("Array").Call("isArray", args[3]).Bool() ||
		(len(args) == 5 && args[4].Type() != js.TypeBoolean) {
		return witnessError(2, errors.New("expected named files, receipt pin, witness bytes and an array of witness pins"))
	}
	keys, err := v3.DecodeKeys([]string{args[1].String()})
	if err != nil {
		return witnessError(2, err)
	}
	if hex.EncodeToString(keys[0]) != args[1].String() {
		return witnessError(2, errors.New("receipt pin must be lowercase hexadecimal"))
	}
	if args[3].Length() == 0 {
		return witnessError(2, errors.New("expected at least one independently pinned witness key"))
	}
	pins := make([]*pqsig.PublicKey, 0, args[3].Length())
	for i := range args[3].Length() {
		pin := args[3].Index(i)
		if pin.Type() != js.TypeString {
			return witnessError(2, errors.New("witness pins must be lowercase hexadecimal strings"))
		}
		parsed, err := witness.ParsePublicPin(pin.String())
		if err != nil {
			return witnessError(2, err)
		}
		pins = append(pins, parsed)
	}
	value := args[2]
	byteArray := js.Global().Get("Uint8Array")
	if value.Type() != js.TypeObject || value.IsNull() || !value.InstanceOf(byteArray) {
		return witnessError(2, errors.New("witness must be Uint8Array bytes"))
	}
	object := js.Global().Get("Object")
	typedArray := object.Call("getPrototypeOf", byteArray.Get("prototype"))
	byteLength := object.Call("getOwnPropertyDescriptor", typedArray, "byteLength").Get("get")
	size := byteLength.Call("call", value).Float()
	data := make([]byte, int(min(size, evidencewitness.MaxPacketBytes+1)))
	if size <= evidencewitness.MaxPacketBytes && js.CopyBytesToGo(data, value) != len(data) {
		return witnessError(2, errors.New("witness bytes changed during read"))
	}
	files, names, err := v3NamedFiles(args[0])
	if err != nil {
		return witnessError(2, err)
	}
	paths, cleanup, err := mountNamedV3(files, names)
	if errors.Is(err, errV3BrowserBound) {
		return witnessError(3, err)
	}
	if err != nil {
		return witnessError(2, err)
	}
	defer cleanup()
	if len(args) == 5 && args[4].Bool() {
		paths = paths[:1]
	} else {
		paths = paths[1:]
	}
	return encodeWitnessReport(witness.VerifyV3Files(context.Background(), paths, keys[0], pins, data))
}

func witnessError(code int, err error) string {
	status := "not_checked"
	if code == 3 {
		status = "unsupported"
	}
	return encodeWitnessReport(witness.Report{Receipt: "not_verified", Witness: status, ExitCode: code, Error: err.Error()})
}

func encodeWitnessReport(report witness.Report) string {
	encoded, err := json.Marshal(report)
	if err != nil {
		return "{\"receipt\":\"not_verified\",\"witness\":\"not_checked\",\"exit_code\":2}\n"
	}
	return string(encoded) + "\n"
}
