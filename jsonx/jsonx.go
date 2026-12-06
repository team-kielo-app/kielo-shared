package jsonx

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"

	"github.com/labstack/echo/v4"
)

var nullLiteral = []byte("null")

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// Serializer is an echo.JSONSerializer that writes nil slices as [] and nil
// maps as {}. Deserialize is echo's default.
type Serializer struct {
	echo.DefaultJSONSerializer
}

var _ echo.JSONSerializer = Serializer{}

// Serialize encodes i with the trailing newline echo's default serializer
// writes, indenting when indent is not empty. The body is buffered, so an
// encoding error leaves the response uncommitted for the error handler.
func (Serializer) Serialize(c echo.Context, i any, indent string) error {
	return Encode(c.Response(), i, indent)
}

// Encode writes v followed by a newline, like json.Encoder. An optional indent
// pretty-prints it like json.Encoder.SetIndent("", indent).
func Encode(w io.Writer, v any, indent ...string) error {
	buf := bufPool.Get().(*bytes.Buffer)
	defer putBuf(buf)
	if err := encodeInto(buf, v, firstIndent(indent)); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// Marshal is json.Marshal with nil collections written as [] and {}.
func Marshal(v any) ([]byte, error) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer putBuf(buf)
	if err := encodeInto(buf, v, ""); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(append([]byte(nil), buf.Bytes()...), []byte("\n")), nil
}

func firstIndent(indent []string) string {
	if len(indent) > 0 {
		return indent[0]
	}
	return ""
}

func putBuf(buf *bytes.Buffer) {
	if buf.Cap() > 1<<20 {
		return
	}
	buf.Reset()
	bufPool.Put(buf)
}

func encodeInto(buf *bytes.Buffer, v any, indent string) error {
	if err := plainEncode(buf, v, indent); err != nil {
		return err
	}
	if !bytes.Contains(buf.Bytes(), nullLiteral) {
		return nil
	}
	nv, changed := normalize(v)
	if !changed {
		return nil
	}
	buf.Reset()
	return plainEncode(buf, nv, indent)
}

func plainEncode(buf *bytes.Buffer, v any, indent string) error {
	enc := json.NewEncoder(buf)
	if indent != "" {
		enc.SetIndent("", indent)
	}
	return enc.Encode(v)
}
