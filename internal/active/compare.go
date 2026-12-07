package active

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"github.com/manivelx/Web-API-Security-Toolkit/internal/netx"
	"github.com/manivelx/Web-API-Security-Toolkit/internal/tlsmeta"
)

var ErrIdenticalCredentials = errors.New("the two identities must use different credentials")

type Requester interface {
	DoWithBearer(context.Context, string, string, string) (*netx.Response, error)
}

type Observation struct {
	StatusCode  int
	BodySize    int64
	Header      http.Header
	TLS         *tlsmeta.Metadata
	fingerprint [32]byte
}

type Comparison struct {
	Owner       Observation
	Other       Observation
	Outcome     string
	Candidate   bool
	Explanation string
}

// CompareObject makes at most two sequential GET requests to one explicit URL.
// Response bodies are hashed in memory only, then cleared before returning.
func CompareObject(ctx context.Context, requester Requester, rawURL, ownerToken, otherToken string) (Comparison, error) {
	if requester == nil {
		return Comparison{}, fmt.Errorf("policy-enforcing requester is required")
	}
	if ownerToken == "" || otherToken == "" {
		return Comparison{}, fmt.Errorf("both identity credentials are required")
	}
	if ownerToken == otherToken {
		return Comparison{}, ErrIdenticalCredentials
	}

	ownerResponse, err := requester.DoWithBearer(ctx, http.MethodGet, rawURL, ownerToken)
	if err != nil {
		return Comparison{}, fmt.Errorf("owner baseline request failed")
	}
	owner := observe(ownerResponse)
	if owner.StatusCode < 200 || owner.StatusCode >= 300 {
		explanation := "The owner identity did not establish a successful baseline; the second identity was not requested."
		switch owner.StatusCode {
		case http.StatusUnauthorized:
			explanation = "The application rejected the owner credential (HTTP 401); the second identity was not requested. Refresh the owner's session and capture a fresh Bearer token from a successful GET of this exact object URL. Also confirm that the supplied object belongs to that owner."
		case http.StatusForbidden, http.StatusNotFound:
			explanation = "The owner identity could not access the supplied object (HTTP " + fmt.Sprint(owner.StatusCode) + "); the second identity was not requested. Confirm the object URL and independently verify that this object belongs to the owner account."
		}
		return Comparison{
			Owner: owner, Outcome: "inconclusive",
			Explanation: explanation,
		}, nil
	}

	otherResponse, err := requester.DoWithBearer(ctx, http.MethodGet, rawURL, otherToken)
	if err != nil {
		return Comparison{
			Owner: owner, Outcome: "inconclusive",
			Explanation: "The owner baseline succeeded, but the other-identity request failed; no authorization conclusion can be made.",
		}, nil
	}
	other := observe(otherResponse)

	result := Comparison{Owner: owner, Other: other, Outcome: "inconclusive"}
	switch {
	case other.StatusCode == http.StatusUnauthorized ||
		other.StatusCode == http.StatusForbidden ||
		other.StatusCode == http.StatusNotFound:
		result.Outcome = "access-denied"
		result.Explanation = "The other identity received an authorization-denial response for the supplied object URL."
	case other.StatusCode >= 200 && other.StatusCode < 300 &&
		owner.BodySize > 0 && owner.BodySize == other.BodySize && owner.fingerprint == other.fingerprint:
		result.Outcome = "potential-cross-identity-exposure"
		result.Candidate = true
		result.Explanation = "Both identities received matching successful representations. This is a low-confidence review candidate, not proof of a vulnerability; confirm object ownership, sensitivity, and intended sharing."
	case other.StatusCode >= 200 && other.StatusCode < 300 && owner.BodySize == 0 && other.BodySize == 0:
		result.Explanation = "Both identities received empty successful responses; there is no representation to compare."
	case other.StatusCode >= 200 && other.StatusCode < 300:
		result.Explanation = "The other identity received a successful but different representation; manual review is required."
	default:
		result.Explanation = "The other-identity response was ambiguous; no authorization conclusion can be made."
	}
	return result, nil
}

func observe(response *netx.Response) Observation {
	if response == nil {
		return Observation{}
	}
	body := response.Body
	fingerprint := sha256.Sum256(body)
	for i := range body {
		body[i] = 0
	}
	response.Body = nil
	return Observation{
		StatusCode:  response.StatusCode,
		BodySize:    int64(len(body)),
		Header:      response.Header.Clone(),
		TLS:         response.TLS,
		fingerprint: fingerprint,
	}
}
