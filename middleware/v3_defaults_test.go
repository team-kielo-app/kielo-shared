package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/team-kielo-app/kielo-shared/envelope"
)

func TestMountV3Defaults_AppliesEnvelopeAndCacheControl(t *testing.T) {
	e := echo.New()
	g := e.Group("/api/v3")
	MountV3Defaults(g)
	g.GET("/thing", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"hello": "world"})
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v3/thing", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Errorf("Cache-Control = %q, want %q (PrivateNoStore not mounted?)", got, "private, no-store")
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	data, ok := body["data"].(map[string]any)
	if !ok {
		t.Fatalf("response body not wrapped in {data:...} envelope: %s", rec.Body.String())
	}
	if data["hello"] != "world" {
		t.Errorf("inner payload not preserved: %v", data)
	}
}

func TestMountV3Defaults_CacheOverrideRespected(t *testing.T) {
	e := echo.New()
	g := e.Group("/api/v3")
	MountV3Defaults(g)
	g.GET("/cached", func(c echo.Context) error {
		c.Response().Header().Set("Cache-Control", "public, max-age=60")
		return c.JSON(http.StatusOK, map[string]string{"x": "y"})
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v3/cached", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=60" {
		t.Errorf("handler override should win; got %q", got)
	}
}

func TestEnvelopeWrapperMountsRecordTheGroup(t *testing.T) {
	e := echo.New()
	v3 := e.Group("/api/v3")
	MountV3Defaults(v3)
	direct := e.Group("/direct")
	UseSingletonEnvelope(direct)
	bare := e.Group("/bare")
	for name, g := range map[string]*echo.Group{"MountV3Defaults": v3, "UseSingletonEnvelope": direct} {
		if !envelope.IsMarked(g) {
			t.Errorf("%s did not mark the group", name)
		}
	}
	if envelope.IsMarked(bare) {
		t.Error("group without the wrapper is marked")
	}
}

func TestSingletonEnvelopeDetectedFromChain(t *testing.T) {
	e := echo.New()
	direct := e.Group("/direct")
	direct.Use(SingletonEnvelopeWrapper())
	if !envelope.IsMarked(direct) {
		t.Fatal("g.Use(SingletonEnvelopeWrapper()) group not detected")
	}
	if !envelope.IsMarked(direct.Group("/sub")) {
		t.Fatal("sub-group of an enveloped group not detected")
	}
	if envelope.IsMarked(e.Group("/plain")) || envelope.IsMarked(e.Group("/p", PrivateNoStore())) {
		t.Fatal("plain group detected as enveloped")
	}
	before := e.Group("/before")
	sub := before.Group("/s")
	before.Use(SingletonEnvelopeWrapper())
	if envelope.IsMarked(sub) {
		t.Fatal("sub-group created before Use must not inherit")
	}
}
