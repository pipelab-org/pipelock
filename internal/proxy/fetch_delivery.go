// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"io"
	"net/http"
)

// responseDeliveryWriter counts response body bytes accepted by the writer.
// This measures the representation written after processing, which can differ
// from the upstream body. It cannot prove the client consumed those bytes.
type responseDeliveryWriter struct {
	http.ResponseWriter
	bytes int64
	err   error
}

func (w *responseDeliveryWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	if n < len(b) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = err
	}
	return n, err
}

func (w *responseDeliveryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// encodeJSON returns an encoding or delivery error. It commits headers only
// after encoding the complete synthetic body, including the trailing newline.
func encodeJSON(w http.ResponseWriter, status int, data any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/json")
	_, err = writeSyntheticResponse(w, status, body)
	return err
}
