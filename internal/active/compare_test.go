package active

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/netx"
)

type fakeRequester struct {
	responses []*netx.Response
	errors    []error
	calls     int
	methods   []string
	urls      []string
	tokens    []string
}

func (f *fakeRequester) DoWithBearer(_ context.Context, method, rawURL, token string) (*netx.Response, error) {
	index := f.calls
	f.calls++
	f.methods = append(f.methods, method)
	f.urls = append(f.urls, rawURL)
	f.tokens = append(f.tokens, token)
	if index < len(f.errors) && f.errors[index] != nil {
		return nil, f.errors[index]
	}
	if index >= len(f.responses) {
		return nil, errors.New("unexpected request")
	}
	return f.responses[index], nil
}

func TestCompareObjectMatchingRepresentationsCreatesCandidate(t *testing.T) {
	owner := &netx.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("same-object")}
	other := &netx.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("same-object")}
	requester := &fakeRequester{responses: []*netx.Response{owner, other}}

	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Candidate || got.Outcome != "potential-cross-identity-exposure" {
		t.Fatalf("expected low-confidence candidate, got %#v", got)
	}
	if requester.calls != 2 || requester.methods[0] != http.MethodGet || requester.methods[1] != http.MethodGet {
		t.Fatalf("expected exactly two GET requests, got %#v", requester)
	}
	if owner.Body != nil || other.Body != nil {
		t.Fatal("response bodies must be cleared before returning")
	}
}

func TestCompareObjectAccessDeniedDoesNotCreateCandidate(t *testing.T) {
	requester := &fakeRequester{responses: []*netx.Response{
		{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("owner-object")},
		{StatusCode: http.StatusForbidden, Header: http.Header{}},
	}}
	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.Candidate || got.Outcome != "access-denied" {
		t.Fatalf("expected access-denied result, got %#v", got)
	}
}

func TestCompareObjectFailedOwnerBaselineStopsBeforeSecondRequest(t *testing.T) {
	requester := &fakeRequester{responses: []*netx.Response{
		{StatusCode: http.StatusUnauthorized, Header: http.Header{}},
	}}
	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != "inconclusive" || requester.calls != 1 {
		t.Fatalf("failed baseline should stop after one request: result=%#v calls=%d", got, requester.calls)
	}
	if !strings.Contains(got.Explanation, "fresh Bearer token") ||
		!strings.Contains(got.Explanation, "exact object URL") {
		t.Fatalf("401 baseline should provide safe, actionable guidance: %q", got.Explanation)
	}
}

func TestCompareObjectDifferentRepresentationsAreInconclusive(t *testing.T) {
	requester := &fakeRequester{responses: []*netx.Response{
		{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("owner-object")},
		{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("different-view")},
	}}
	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.Candidate || got.Outcome != "inconclusive" {
		t.Fatalf("different representations must be inconclusive: %#v", got)
	}
}

func TestCompareObjectRejectsIdenticalCredentialsBeforeRequest(t *testing.T) {
	requester := &fakeRequester{}
	if _, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "same", "same"); !errors.Is(err, ErrIdenticalCredentials) {
		t.Fatalf("expected identical-credential error, got %v", err)
	}
	if requester.calls != 0 {
		t.Fatalf("identical credentials caused %d requests", requester.calls)
	}
}

func TestCompareObjectTransportFailureIsInconclusive(t *testing.T) {
	requester := &fakeRequester{
		responses: []*netx.Response{{StatusCode: http.StatusOK, Header: http.Header{}, Body: []byte("owner")}},
		errors:    []error{nil, errors.New("secret-bearing transport error")},
	}
	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != "inconclusive" || got.Candidate {
		t.Fatalf("transport failure must remain inconclusive: %#v", got)
	}
}

func TestCompareObjectEmptySuccessfulResponsesDoNotCreateCandidate(t *testing.T) {
	requester := &fakeRequester{responses: []*netx.Response{
		{StatusCode: http.StatusOK, Header: http.Header{}},
		{StatusCode: http.StatusOK, Header: http.Header{}},
	}}
	got, err := CompareObject(context.Background(), requester, "http://localhost:3000/api/item/7", "owner-token", "other-token")
	if err != nil {
		t.Fatal(err)
	}
	if got.Candidate || got.Outcome != "inconclusive" {
		t.Fatalf("empty representations must not create a candidate: %#v", got)
	}
}
