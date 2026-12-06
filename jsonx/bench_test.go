package jsonx_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/team-kielo-app/kielo-shared/jsonx"
)

func reflectValue(v any) reflect.Value { return reflect.ValueOf(v) }

type benchItem struct {
	ID       string            `json:"id"`
	Title    string            `json:"title"`
	Score    float64           `json:"score"`
	Tags     []string          `json:"tags"`
	Meta     map[string]string `json:"meta"`
	Author   *benchAuthor      `json:"author"`
	Sections []benchSection    `json:"sections"`
}

type benchAuthor struct {
	Name string  `json:"name"`
	Bio  *string `json:"bio"`
}

type benchSection struct {
	Heading string   `json:"heading"`
	Words   []string `json:"words"`
}

type benchPage struct {
	Items []benchItem `json:"items"`
	Next  *string     `json:"next_page_key"`
}

func benchBody(nils bool) benchPage {
	next, bio := "cursor", "bio"
	p := benchPage{Next: &next}
	for i := 0; i < 50; i++ {
		it := benchItem{
			ID: fmt.Sprintf("id-%d", i), Title: "A reasonably long article title", Score: 0.5,
			Author: &benchAuthor{Name: "Writer", Bio: &bio},
			Sections: []benchSection{
				{Heading: "One", Words: []string{"yksi", "kaksi", "kolme"}},
				{Heading: "Two", Words: []string{"nelja", "viisi"}},
			},
			Tags: []string{"a", "b"}, Meta: map[string]string{"k": "v"},
		}
		if nils && i%2 == 0 {
			it.Tags, it.Meta = nil, nil
			it.Sections[1].Words = nil
		}
		p.Items = append(p.Items, it)
	}
	return p
}

// nullFreeButPointerNull has a nil pointer on every item (null on the wire, no
// nil collection): the walk runs but finds nothing to rewrite.
func benchPointerNull() benchPage {
	p := benchBody(false)
	p.Next = nil
	for i := range p.Items {
		p.Items[i].Author.Bio = nil
	}
	return p
}

func BenchmarkStdlibNullFree(b *testing.B) {
	v := benchBody(false)
	for i := 0; i < b.N; i++ {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(v)
	}
}

func BenchmarkJSONXNullFree(b *testing.B) {
	v := benchBody(false)
	for i := 0; i < b.N; i++ {
		_ = jsonx.Encode(discard{}, v)
	}
}

func BenchmarkStdlibPointerNull(b *testing.B) {
	v := benchPointerNull()
	for i := 0; i < b.N; i++ {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(v)
	}
}

func BenchmarkJSONXPointerNull(b *testing.B) {
	v := benchPointerNull()
	for i := 0; i < b.N; i++ {
		_ = jsonx.Encode(discard{}, v)
	}
}

func BenchmarkStdlibNilCollections(b *testing.B) {
	v := benchBody(true)
	for i := 0; i < b.N; i++ {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(v)
	}
}

func BenchmarkJSONXNilCollections(b *testing.B) {
	v := benchBody(true)
	for i := 0; i < b.N; i++ {
		_ = jsonx.Encode(discard{}, v)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
