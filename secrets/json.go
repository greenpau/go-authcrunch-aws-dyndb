// Copyright 2026 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package secrets

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

// Bound traversal before marshaling, rejecting lossy strings and Go values with
// implicit/custom serialization. The depth bound also terminates cyclic input.
func validSecretJSON(value any, depth int, nodes, text *int) bool {
	*nodes--
	if *nodes < 0 {
		return false
	}
	validString := func(s string) bool {
		*text -= len(s)
		return *text >= 0 && utf8.ValidString(s)
	}
	switch v := value.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case string:
		return validString(v)
	case json.Number:
		return len(v) > 0 && len(v) <= 128 && validString(string(v)) && json.Valid([]byte(v)) && (v[0] == '-' || v[0] >= '0' && v[0] <= '9')
	case float64:
		return !math.IsNaN(v) && !math.IsInf(v, 0)
	case float32:
		return !math.IsNaN(float64(v)) && !math.IsInf(float64(v), 0)
	case []string:
		if v == nil {
			return true
		}
		if depth >= 16 || len(v) > *nodes {
			return false
		}
		for _, item := range v {
			if !validSecretJSON(item, depth+1, nodes, text) {
				return false
			}
		}
	case []any:
		if v == nil {
			return true
		}
		if depth >= 16 || len(v) > *nodes {
			return false
		}
		for _, item := range v {
			if !validSecretJSON(item, depth+1, nodes, text) {
				return false
			}
		}
	case map[string]any:
		if v == nil {
			return true
		}
		if depth >= 16 || len(v) > *nodes {
			return false
		}
		for key, item := range v {
			if !validString(key) || !validSecretJSON(item, depth+1, nodes, text) {
				return false
			}
		}
	default:
		return false
	}
	return true
}

func validRecord(values map[string]any) bool {
	if len(values) == 0 || len(values) > maxKeys {
		return false
	}
	for key := range values {
		if !dynamo.ValidText(key, 256) {
			return false
		}
	}
	nodes, text := 4096, maxPayload
	return validSecretJSON(values, 0, &nodes, &text)
}

// DecodeRecord decodes one JSON secret object without rewriting invalid text
// or accepting duplicate object keys. Numbers retain their original JSON form.
func DecodeRecord(data []byte) (map[string]any, error) {
	if len(data) > maxPayload || !utf8.Valid(data) || !json.Valid(data) || !validUnicodeEscapes(data) {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0)
	record, ok := value.(map[string]any)
	if err != nil || !ok || !validRecord(record) {
		return nil, ErrInvalid
	}
	return record, nil
}

// json.Valid accepts unpaired UTF-16 escapes even though decoding them changes
// the submitted bytes to U+FFFD. Scan the escapes after checking JSON syntax so
// hexadecimal units and the remaining lengths of all escapes are known.
func validUnicodeEscapes(data []byte) bool {
	for {
		index := bytes.IndexByte(data, '\\')
		if index < 0 {
			return true
		}
		data = data[index+1:]
		if data[0] != 'u' {
			data = data[1:]
			continue
		}
		unit, _ := strconv.ParseUint(string(data[1:5]), 16, 16)
		data = data[5:]
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
				return false
			}
			low, _ := strconv.ParseUint(string(data[2:6]), 16, 16)
			if low < 0xdc00 || low > 0xdfff {
				return false
			}
			data = data[6:]
		case unit >= 0xdc00 && unit <= 0xdfff:
			return false
		}
	}
}

func decodeValue(d *json.Decoder, depth int) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return token, nil
	}
	if depth >= 16 {
		return nil, ErrInvalid
	}
	if delimiter == '{' {
		object := make(map[string]any)
		for d.More() {
			token, err := d.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return nil, ErrInvalid
			}
			if _, duplicate := object[key]; duplicate {
				return nil, ErrInvalid
			}
			value, err := decodeValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		_, err := d.Token()
		return object, err
	}
	values := make([]any, 0)
	for d.More() {
		value, err := decodeValue(d, depth+1)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	_, err = d.Token()
	return values, err
}
